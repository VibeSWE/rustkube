//! Ports of the Go network parsers behind the `ipv4`, `ipv6`, `cidr`, `mac`
//! and `uri` formats (and the `email` domain literal).
//!
//! * [`std_parse_ip`]: Go 1.26 `net.ParseIP` = `net/netip.ParseAddr` without
//!   a zone (`net/ip.go:527-540`, `net/netip/netip.go:114-341`).
//! * [`sloppy_parse_ip`] / [`sloppy_parse_cidr`]: `k8s.io/utils/net`
//!   `ParseIPSloppy` / `ParseCIDRSloppy`, the pre-Go-1.17 parser forked in
//!   `internal/third_party/forked/golang/net/ip.go` (leading zeros allowed).
//! * [`is_mac`]: Go `net.ParseMAC` (`net/mac.go:40-103`).
//! * [`is_request_uri`]: Go 1.26 `url.ParseRequestURI` (`net/url/url.go`),
//!   with `urlstrictcolons` at its Go 1.26 default (strict), which the
//!   upstream module selects (`godebug default=go1.26`).

/// Result of Go `netip.ParseAddr`.
#[derive(Copy, Clone)]
pub(crate) struct Addr {
    pub(crate) is4: bool,
    pub(crate) has_zone: bool,
}

/// Go `netip.ParseAddr` over bytes (the URL host path feeds it unescaped,
/// possibly non-UTF-8, bytes).
pub(crate) fn parse_addr(s: &[u8]) -> Option<Addr> {
    for &c in s {
        match c {
            b'.' => {
                return ipv4_fields_ok(s).then_some(Addr {
                    is4: true,
                    has_zone: false,
                });
            }
            b':' => return parse_ipv6(s),
            b'%' => return None,
            _ => {}
        }
    }
    None
}

/// Go `net.ParseIP`.
pub(crate) fn std_parse_ip(s: &[u8]) -> bool {
    parse_addr(s).is_some_and(|a| !a.has_zone)
}

/// netip `parseIPv4Fields`: four decimal fields, no leading zeros, <= 255.
fn ipv4_fields_ok(s: &[u8]) -> bool {
    let mut val: u32 = 0;
    let mut pos = 0;
    let mut dig_len = 0;
    let mut prev = None;
    for (i, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return false;
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;
            if val > 255 {
                return false;
            }
        } else if c == b'.' {
            if i == 0 || i + 1 == s.len() || prev == Some(b'.') {
                return false;
            }
            if pos == 3 {
                return false;
            }
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return false;
        }
        prev = Some(c);
    }
    pos >= 3
}

fn hex_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'a'..=b'f' => Some(u32::from(c - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(c - b'A') + 10),
        _ => None,
    }
}

/// netip `parseIPv6`.
fn parse_ipv6(input: &[u8]) -> Option<Addr> {
    let (mut s, has_zone) = match input.iter().position(|&c| c == b'%') {
        Some(i) => {
            let (addr, zone) = input.split_at(i);
            if zone.len() <= 1 {
                return None;
            }
            (addr, true)
        }
        None => (input, false),
    };
    let v6 = Addr {
        is4: false,
        has_zone,
    };
    let mut ellipsis: Option<usize> = None;
    if let Some(rest) = s.strip_prefix(b"::") {
        ellipsis = Some(0);
        s = rest;
        if s.is_empty() {
            return Some(v6);
        }
    }
    let mut i = 0usize;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while let Some(d) = s.get(off).copied().and_then(hex_val) {
            acc = (acc << 4) + d;
            if off > 3 || acc > 0xFFFF {
                return None;
            }
            off += 1;
        }
        if off == 0 {
            return None;
        }
        if s.get(off) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                return None;
            }
            if i + 4 > 16 || !ipv4_fields_ok(s) {
                return None;
            }
            s = &[];
            i += 4;
            break;
        }
        i += 2;
        s = s.get(off..).unwrap_or_default();
        let Some((&c, rest)) = s.split_first() else {
            break;
        };
        if c != b':' || rest.is_empty() {
            return None;
        }
        s = rest;
        if let Some(rest) = s.strip_prefix(b":") {
            if ellipsis.is_some() {
                return None;
            }
            ellipsis = Some(i);
            s = rest;
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return None;
    }
    // Short addresses need a `::`; a full one must not have one.
    (ellipsis.is_some() == (i < 16)).then_some(v6)
}

const BIG: u32 = 0x00FF_FFFF;

/// forked `dtoi`: decimal digits, failing at `BIG`.
fn dtoi(s: &[u8]) -> Option<(u32, usize)> {
    let mut n: u32 = 0;
    let mut i = 0;
    while let Some(&c) = s.get(i).filter(|c| c.is_ascii_digit()) {
        n = n * 10 + u32::from(c - b'0');
        if n >= BIG {
            return None;
        }
        i += 1;
    }
    (i > 0).then_some((n, i))
}

/// forked `xtoi`: hex digits, failing at `BIG`.
fn xtoi(s: &[u8]) -> Option<(u32, usize)> {
    let mut n: u32 = 0;
    let mut i = 0;
    while let Some(d) = s.get(i).copied().and_then(hex_val) {
        n = n * 16 + d;
        if n >= BIG {
            return None;
        }
        i += 1;
    }
    (i > 0).then_some((n, i))
}

/// forked `parseIPv4`: four dot-separated decimal fields <= 255.
fn sloppy_v4(mut s: &[u8]) -> bool {
    for i in 0..4 {
        if s.is_empty() {
            return false;
        }
        if i > 0 {
            let Some(rest) = s.strip_prefix(b".") else {
                return false;
            };
            s = rest;
        }
        let Some((n, c)) = dtoi(s) else {
            return false;
        };
        if n > 0xFF {
            return false;
        }
        s = s.get(c..).unwrap_or_default();
    }
    s.is_empty()
}

/// forked `parseIPv6` (no zones).
fn sloppy_v6(mut s: &[u8]) -> bool {
    let mut ellipsis: Option<usize> = None;
    if let Some(rest) = s.strip_prefix(b"::") {
        ellipsis = Some(0);
        s = rest;
        if s.is_empty() {
            return true;
        }
    }
    let mut i = 0usize;
    while i < 16 {
        let Some((n, c)) = xtoi(s) else {
            return false;
        };
        if n > 0xFFFF {
            return false;
        }
        if s.get(c) == Some(&b'.') {
            if ellipsis.is_none() && i != 12 {
                return false;
            }
            if i + 4 > 16 || !sloppy_v4(s) {
                return false;
            }
            s = &[];
            i += 4;
            break;
        }
        i += 2;
        s = s.get(c..).unwrap_or_default();
        let Some((&first, rest)) = s.split_first() else {
            break;
        };
        if first != b':' || rest.is_empty() {
            return false;
        }
        s = rest;
        if let Some(rest) = s.strip_prefix(b":") {
            if ellipsis.is_some() {
                return false;
            }
            ellipsis = Some(i);
            s = rest;
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return false;
    }
    if i < 16 {
        ellipsis.is_some()
    } else {
        ellipsis.is_none()
    }
}

/// `ParseIPSloppy`: dispatch on the first `.` or `:`.
pub(crate) fn sloppy_parse_ip(s: &[u8]) -> bool {
    match s.iter().find(|&&c| c == b'.' || c == b':') {
        Some(b'.') => sloppy_v4(s),
        Some(_) => sloppy_v6(s),
        None => false,
    }
}

/// `ParseCIDRSloppy`: `<ip>/<prefix>` with the prefix within the family.
pub(crate) fn sloppy_parse_cidr(s: &[u8]) -> bool {
    let Some(i) = s.iter().position(|&c| c == b'/') else {
        return false;
    };
    let (addr, mask) = s.split_at(i);
    let mask = mask.get(1..).unwrap_or_default();
    let bits = if sloppy_v4(addr) {
        32
    } else if sloppy_v6(addr) {
        128
    } else {
        return false;
    };
    matches!(dtoi(mask), Some((n, used)) if used == mask.len() && n <= bits)
}

/// net `xtoi2`: two hex digits, then `e` unless the input ends there.
fn xtoi2(s: &[u8], e: u8) -> bool {
    if s.len() > 2 && s.get(2) != Some(&e) {
        return false;
    }
    matches!(s, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
}

/// Go `net.ParseMAC`: 6, 8 or 20 octets as `xx:xx…`, `xx-xx…`,
/// `xxxx.xxxx…` or plain hex.
pub(crate) fn is_mac(s: &[u8]) -> bool {
    let len = s.len();
    if len < 12 {
        return false;
    }
    let octets_ok = |n: usize| matches!(n, 6 | 8 | 20);
    let tail = |x: usize| s.get(x..).unwrap_or_default();
    match (s.get(2).copied(), s.get(4).copied()) {
        (Some(sep @ (b':' | b'-')), _) => {
            if !(len + 1).is_multiple_of(3) || !octets_ok((len + 1) / 3) {
                return false;
            }
            (0..(len + 1) / 3).all(|i| xtoi2(tail(3 * i), sep))
        }
        (_, Some(b'.')) => {
            if !(len + 1).is_multiple_of(5) || !octets_ok(2 * (len + 1) / 5) {
                return false;
            }
            (0..(len + 1) / 5).all(|k| {
                let x = 5 * k;
                xtoi2(s.get(x..x + 2).unwrap_or_default(), 0) && xtoi2(tail(x + 2), b'.')
            })
        }
        _ => {
            if !len.is_multiple_of(2) || !octets_ok(len / 2) {
                return false;
            }
            (0..len / 2).all(|i| xtoi2(s.get(2 * i..2 * i + 2).unwrap_or_default(), 0))
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Mode {
    /// `encodePath` / `encodeUserPassword`: only `%` escapes are checked.
    Plain,
    Host,
    Zone,
}

/// `shouldEscape(c, encodeHost)` (`gen_encoding_table.go:153-226`).
fn host_should_escape(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"-_.~".contains(&c))
}

/// Go `unhex` for a byte `ishex` accepted.
fn unhex(c: u8) -> u8 {
    9 * (c >> 6) + (c & 15)
}

/// Go `url.unescape`: the unescaped bytes, or `None` where Go errors.
fn unescape(s: &[u8], mode: Mode) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if c == b'%' {
            let (Some(&h), Some(&l)) = (s.get(i + 1), s.get(i + 2)) else {
                return None;
            };
            if !h.is_ascii_hexdigit() || !l.is_ascii_hexdigit() {
                return None;
            }
            let pct25 = h == b'2' && l == b'5';
            let v = (unhex(h) << 4) | unhex(l);
            if mode == Mode::Host && unhex(h) < 8 && !pct25 {
                return None;
            }
            if mode == Mode::Zone && !pct25 && v != b' ' && host_should_escape(v) {
                return None;
            }
            out.push(v);
            i += 3;
        } else {
            if matches!(mode, Mode::Host | Mode::Zone) && c < 0x80 && host_should_escape(c) {
                return None;
            }
            out.push(c);
            i += 1;
        }
    }
    Some(out)
}

/// `validOptionalPort`: empty, or `:` followed by ASCII digits.
fn valid_optional_port(p: &str) -> bool {
    p.is_empty()
        || p.strip_prefix(':')
            .is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()))
}

/// `validUserinfo`: ASCII alphanumerics and `-._:~!$&'()*+,;=%@`.
fn valid_userinfo(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&c))
}

/// `getScheme`: `Err` only for a leading `:`.
fn get_scheme(raw: &str) -> Result<(&str, &str), ()> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i == 0 => return Err(()),
            b':' => {
                let (scheme, rest) = raw.split_at(i);
                return Ok((scheme, rest.get(1..).unwrap_or_default()));
            }
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

/// `parseHost`.
fn parse_host(scheme: &str, host: &str) -> bool {
    if let Some(open) = host.rfind('[') {
        if open > 0 {
            return false;
        }
        let Some(close) = host.rfind(']') else {
            return false;
        };
        let (bracketed, colon_port) = host.split_at(close);
        let colon_port = colon_port.get(1..).unwrap_or_default();
        if !valid_optional_port(colon_port) {
            return false;
        }
        let hostname = bracketed.get(1..).unwrap_or_default();
        let unescaped = match hostname.find("%25") {
            Some(z) => {
                let (h, zone) = hostname.split_at(z);
                let (Some(mut a), Some(b)) = (
                    unescape(h.as_bytes(), Mode::Host),
                    unescape(zone.as_bytes(), Mode::Zone),
                ) else {
                    return false;
                };
                a.extend_from_slice(&b);
                a
            }
            None => match unescape(hostname.as_bytes(), Mode::Host) {
                Some(a) => a,
                None => return false,
            },
        };
        return parse_addr(&unescaped).is_some_and(|a| !a.is4);
    }
    if let Some(first) = host.find(':') {
        let last = host.rfind(':').unwrap_or(first);
        let i = if last != first && scheme != "http" && scheme != "https" {
            last
        } else {
            first
        };
        if !valid_optional_port(host.get(i..).unwrap_or_default()) {
            return false;
        }
    }
    unescape(host.as_bytes(), Mode::Host).is_some()
}

/// `parseAuthority`.
fn parse_authority(scheme: &str, authority: &str) -> bool {
    match authority.rfind('@') {
        None => parse_host(scheme, authority),
        Some(i) => {
            let (userinfo, host) = authority.split_at(i);
            parse_host(scheme, host.get(1..).unwrap_or_default())
                && valid_userinfo(userinfo)
                && unescape(userinfo.as_bytes(), Mode::Plain).is_some()
        }
    }
}

/// Go `url.ParseRequestURI(raw) == nil` (`url.go:420-510`). Fragments are not
/// split off: `#` is part of the path or opaque text.
pub(crate) fn is_request_uri(raw: &str) -> bool {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) || raw.is_empty() {
        return false;
    }
    if raw == "*" {
        return true;
    }
    let Ok((scheme, rest)) = get_scheme(raw) else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    let rest = match rest.strip_suffix('?') {
        Some(r) if !r.contains('?') => r,
        _ => rest.split_once('?').map_or(rest, |(r, _)| r),
    };
    if !rest.starts_with('/') {
        // An opaque `scheme:text` is accepted unchecked; a relative path is not
        // a request URI.
        return !scheme.is_empty();
    }
    let mut path = rest;
    if !scheme.is_empty() {
        if let Some(after) = rest.strip_prefix("//") {
            let (authority, p) = after.find('/').map_or((after, ""), |i| after.split_at(i));
            if !parse_authority(&scheme, authority) {
                return false;
            }
            path = p;
        }
    }
    unescape(path.as_bytes(), Mode::Plain).is_some()
}
