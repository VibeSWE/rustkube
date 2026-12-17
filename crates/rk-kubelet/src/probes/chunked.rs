//! Strict HTTP/1.1 chunk framing for probe socket reuse. The caller's probe
//! deadline covers all reads. Count framing as well as payload against the cap.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::MAX_KEEPALIVE_DRAIN;

const MAX_CHUNKS: usize = 256;
const MAX_LINE: usize = 1024;
const MAX_TRAILERS: usize = 4096;

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn skip_ws(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

fn skip_token(bytes: &[u8]) -> Option<&[u8]> {
    let len = bytes.iter().take_while(|&&b| token(b)).count();
    bytes.get(len..).filter(|_| len != 0)
}

fn skip_value(bytes: &[u8]) -> Option<&[u8]> {
    let Some(mut rest) = bytes.strip_prefix(b"\"") else {
        return skip_token(bytes);
    };
    loop {
        let (&byte, tail) = rest.split_first()?;
        rest = tail;
        let value = match byte {
            b'"' => return Some(rest),
            b'\\' => {
                let (&escaped, tail) = rest.split_first()?;
                rest = tail;
                escaped
            }
            other => other,
        };
        if (value < 32 && value != b'\t') || value == 127 {
            return None;
        }
    }
}

fn parse_size(line: &[u8]) -> Option<usize> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (hex, mut rest) = line.split_at_checked(digits)?;
    let size = usize::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
    while !rest.is_empty() {
        rest = skip_token(skip_ws(skip_ws(rest).strip_prefix(b";")?))?;
        if let Some(value) = skip_ws(rest).strip_prefix(b"=") {
            rest = skip_value(skip_ws(value))?;
        }
    }
    Some(size)
}

fn valid_trailer(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some((name, value)) = line.split_at_checked(colon) else {
        return false;
    };
    !name.is_empty()
        && name.iter().copied().all(token)
        && ![
            b"content-length".as_slice(),
            b"transfer-encoding",
            b"connection",
            b"host",
            b"trailer",
        ]
        .iter()
        .any(|key| name.eq_ignore_ascii_case(key))
        && value.iter().all(|&b| b == b'\t' || (b >= 32 && b != 127))
}

/// Returns the next line and advances past its CRLF. A failed read or an
/// incomplete line is never interpreted as a terminating empty trailer.
async fn line<'a, S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &'a mut Vec<u8>,
    pos: &mut usize,
    scratch: &mut [u8],
) -> Option<&'a [u8]> {
    let start = *pos;
    let mut scan = start;
    loop {
        if let Some(n) = buf.get(scan..)?.iter().position(|&b| b == b'\n') {
            let end = scan + n;
            if end - start > MAX_LINE + 1 {
                return None;
            }
            *pos = end + 1;
            return buf.get(start..end)?.strip_suffix(b"\r");
        }
        scan = buf.len();
        if scan - start > MAX_LINE + 1 {
            return None;
        }
        read_more(s, buf, scratch).await?;
    }
}

async fn read_more<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    scratch: &mut [u8],
) -> Option<()> {
    let room = MAX_KEEPALIVE_DRAIN
        .checked_sub(buf.len())?
        .min(scratch.len());
    if room == 0 {
        return None;
    }
    let n = s.read(scratch.get_mut(..room)?).await.ok()?;
    if n == 0 {
        return None;
    }
    buf.extend_from_slice(scratch.get(..n)?);
    Some(())
}

pub(super) async fn drain<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    head_end: usize,
    scratch: &mut [u8],
) -> Option<()> {
    buf.drain(..head_end);
    let mut pos = 0;
    for count in 0..=MAX_CHUNKS {
        let size = parse_size(line(s, buf, &mut pos, scratch).await?)?;
        if size == 0 {
            let start = pos;
            loop {
                let field = line(s, buf, &mut pos, scratch).await?;
                if pos - start > MAX_TRAILERS {
                    return None;
                }
                if field.is_empty() {
                    return (pos == buf.len()).then_some(());
                }
                if !valid_trailer(field) {
                    return None;
                }
            }
        }
        let end = pos.checked_add(size)?;
        pos = end.checked_add(2)?;
        if count == MAX_CHUNKS || pos > MAX_KEEPALIVE_DRAIN {
            return None;
        }
        while buf.len() < pos {
            read_more(s, buf, scratch).await?;
        }
        if buf.get(end..pos)? != b"\r\n" {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::{ProbeUrl, build_request_with_connection, run_http_cached};
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reuse_two_chunked_probes_then_drop_on_bad_framing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = ProbeUrl {
            https: false,
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
            path: "/healthz".to_owned(),
        };
        let (req, keep) = build_request_with_connection(&url, &[], true);
        let len = req.len();
        let server = tokio::spawn(async move {
            let mut request = vec![0; len];
            // Exactly one accept for the first three probes. The fourth needs
            // a new socket even though we leave the broken connection open.
            let (mut first, _) = listener.accept().await.unwrap();
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n";
            for body in [
                b"2;foo=\"a;b\"\r\nok\r\n0\r\nX-Check: ok\r\n\r\n".as_slice(),
                b"1\r\no\r\n1\r\nk\r\n0\r\n\r\n",
                b"2\r\nokXX0\r\n\r\n",
            ] {
                first.read_exact(&mut request).await.unwrap();
                first.write_all(head).await.unwrap();
                first.write_all(body).await.unwrap();
            }
            let (mut second, _) = listener.accept().await.unwrap();
            second.read_exact(&mut request).await.unwrap();
            second.write_all(head).await.unwrap();
            second.write_all(b"10001\r\n").await.unwrap();
        });
        let mut cached = None;
        let mut buf = Vec::new();
        let shown = url.to_string();
        for reusable in [true, true, false, false] {
            let outcome = run_http_cached(
                &url,
                &[],
                req.as_bytes(),
                keep,
                &shown,
                Duration::from_secs(2),
                &mut buf,
                &mut cached,
            )
            .await;
            assert!(outcome.ok, "{outcome:?}");
            assert_eq!(cached.is_some(), reusable);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ambiguous_framing_and_close_never_enter_the_cache() {
        for header in [
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 5",
            "Transfer-Encoding: chunked\r\nConnection: close",
        ] {
            let (mut client, mut server) = tokio::io::duplex(256);
            server
                .write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n0\r\n\r\n").as_bytes())
                .await
                .unwrap();
            server.shutdown().await.unwrap();
            let (_, reusable) = super::super::exchange_bytes(
                &mut client,
                b"GET / HTTP/1.1\r\n\r\n",
                true,
                &mut Vec::new(),
            )
            .await
            .unwrap();
            assert!(!reusable, "{header}");
        }
    }

    #[tokio::test]
    async fn strict_limits_and_terminator() {
        for input in [
            b"0\r\n".as_slice(),
            b"0\r\n\r\nextra",
            b"+2\r\nok\r\n0\r\n\r\n",
            b"1;=\r\nx\r\n0\r\n\r\n",
            b"0\r\nContent-Length: 1\r\n\r\n",
            b"0\r\nbad trailer\r\n\r\n",
        ] {
            assert!(
                drain(&mut b"".as_slice(), &mut input.to_vec(), 0, &mut [0; 16])
                    .await
                    .is_none()
            );
        }
        let mut many = b"1\r\nx\r\n".repeat(MAX_CHUNKS + 1);
        many.extend_from_slice(b"0\r\n\r\n");
        assert!(
            drain(&mut many.as_slice(), &mut Vec::new(), 0, &mut [0; 7])
                .await
                .is_none()
        );
    }
}
