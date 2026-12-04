//! `PodLogOptions` / `PodExecOptions` / `PodAttachOptions` /
//! `PodPortForwardOptions` query decoding and validation, and their kubelet
//! query encodings (upstream `pod.LogLocation` / `streamParams`).

use rk_api_meta::Status;

use super::route::hex;
use crate::error::{ApiError, ApiResult};

/// Longest accepted raw query string.
pub const MAX_QUERY_LEN: usize = 16 * 1024;
/// Most `key=value` pairs accepted in one query.
pub const MAX_QUERY_PAIRS: usize = 256;
/// Most `command` arguments accepted for `exec`.
pub const MAX_COMMAND_ARGS: usize = 128;
/// Most ports accepted for one `portforward` (kubelet WebSocket channel cap).
pub const MAX_PORTS: usize = 127;

/// A decoded `application/x-www-form-urlencoded` query.
#[derive(Debug, Default)]
pub(crate) struct Query {
    pairs: Vec<(String, String)>,
}

fn decode(raw: &str) -> ApiResult<String> {
    let mut out = Vec::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let v = b
                    .get(i + 1)
                    .and_then(|&h| hex(h))
                    .zip(b.get(i + 2).and_then(|&l| hex(l)));
                let Some((hi, lo)) = v else {
                    return Err(ApiError::bad_request("malformed percent-encoding in query"));
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_utf8| ApiError::bad_request("query is not valid UTF-8"))
}

impl Query {
    /// Parses a raw query (without `?`), bounded by [`MAX_QUERY_LEN`] /
    /// [`MAX_QUERY_PAIRS`].
    pub(crate) fn parse(raw: &str) -> ApiResult<Self> {
        if raw.len() > MAX_QUERY_LEN {
            return Err(ApiError::bad_request("query string too long"));
        }
        let mut pairs = Vec::new();
        for part in raw.split('&').filter(|p| !p.is_empty()) {
            if pairs.len() == MAX_QUERY_PAIRS {
                return Err(ApiError::bad_request("too many query parameters"));
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((decode(k)?, decode(v)?));
        }
        Ok(Self { pairs })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.pairs
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Go `strconv.ParseBool` (absent → `false`).
    fn bool(&self, key: &str) -> ApiResult<bool> {
        match self.get(key) {
            Some("1" | "t" | "T" | "true" | "True" | "TRUE") => Ok(true),
            None | Some("0" | "f" | "F" | "false" | "False" | "FALSE") => Ok(false),
            Some(v) => Err(ApiError::bad_request(format!(
                "invalid boolean value {v:?} for query parameter {key:?}"
            ))),
        }
    }

    fn int(&self, key: &str) -> ApiResult<Option<i64>> {
        self.get(key)
            .map(|v| {
                v.parse::<i64>().map_err(|_parse| {
                    ApiError::bad_request(format!(
                        "invalid integer value {v:?} for query parameter {key:?}"
                    ))
                })
            })
            .transpose()
    }

    fn container(&self) -> Option<String> {
        self.get("container")
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
    }
}

/// Percent-encodes everything but RFC 3986 unreserved bytes.
pub(crate) fn encode_into(out: &mut String, v: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
            ));
            out.push(char::from(
                HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
            ));
        }
    }
}

fn push_param(out: &mut String, k: &str, v: &str) {
    if !out.is_empty() {
        out.push('&');
    }
    out.push_str(k);
    out.push('=');
    encode_into(out, v);
}

#[cold]
#[inline(never)]
fn invalid_log_options(name: &str, msg: &str) -> ApiError {
    ApiError::from_status(Status::failure(
        422,
        "Invalid",
        format!("PodLogOptions \"{name}\" is invalid: {msg}"),
    ))
}

/// `PodLogOptions`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LogOptions {
    pub(crate) container: Option<String>,
    follow: bool,
    previous: bool,
    timestamps: bool,
    since_seconds: Option<i64>,
    since_time: Option<String>,
    tail_lines: Option<i64>,
    limit_bytes: Option<i64>,
}

impl LogOptions {
    /// Decodes and validates (upstream `ValidatePodLogOptions`) the query.
    ///
    /// `insecureSkipTLSVerifyBackend=true` is refused: kubelet serving
    /// certificates are always verified.
    pub(crate) fn parse(q: &Query, pod: &str) -> ApiResult<Self> {
        if q.bool("insecureSkipTLSVerifyBackend")? {
            return Err(ApiError::bad_request(
                "insecureSkipTLSVerifyBackend is not supported: kubelet serving certificates are always verified",
            ));
        }
        let o = Self {
            container: q.container(),
            follow: q.bool("follow")?,
            previous: q.bool("previous")?,
            timestamps: q.bool("timestamps")?,
            since_seconds: q.int("sinceSeconds")?,
            since_time: q
                .get("sinceTime")
                .filter(|v| !v.is_empty())
                .map(str::to_owned),
            tail_lines: q.int("tailLines")?,
            limit_bytes: q.int("limitBytes")?,
        };
        if o.tail_lines.is_some_and(|n| n < 0) {
            return Err(invalid_log_options(
                pod,
                "tailLines: Invalid value: must be greater than or equal to 0",
            ));
        }
        if o.limit_bytes.is_some_and(|n| n < 1) {
            return Err(invalid_log_options(
                pod,
                "limitBytes: Invalid value: must be greater than 0",
            ));
        }
        if o.since_seconds.is_some_and(|n| n < 1) {
            return Err(invalid_log_options(
                pod,
                "sinceSeconds: Invalid value: must be greater than 0",
            ));
        }
        if o.since_seconds.is_some() && o.since_time.is_some() {
            return Err(invalid_log_options(
                pod,
                "at most one of `sinceTime` or `sinceSeconds` may be specified",
            ));
        }
        if let Some(t) = &o.since_time {
            if !is_rfc3339(t) {
                return Err(ApiError::bad_request(format!(
                    "invalid sinceTime {t:?}: expected RFC 3339"
                )));
            }
        }
        Ok(o)
    }

    /// Kubelet `/containerLogs` query.
    pub(crate) fn kubelet_query(&self) -> String {
        let mut q = String::new();
        for (k, on) in [
            ("follow", self.follow),
            ("previous", self.previous),
            ("timestamps", self.timestamps),
        ] {
            if on {
                push_param(&mut q, k, "true");
            }
        }
        if let Some(n) = self.since_seconds {
            push_param(&mut q, "sinceSeconds", &n.to_string());
        }
        if let Some(t) = &self.since_time {
            push_param(&mut q, "sinceTime", t);
        }
        if let Some(n) = self.tail_lines {
            push_param(&mut q, "tailLines", &n.to_string());
        }
        if let Some(n) = self.limit_bytes {
            push_param(&mut q, "limitBytes", &n.to_string());
        }
        q
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)` shape check.
fn is_rfc3339(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |r: core::ops::Range<usize>| {
        b.get(r)
            .is_some_and(|s| !s.is_empty() && s.iter().all(u8::is_ascii_digit))
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(digits(0..4) && at(4, b'-') && digits(5..7) && at(7, b'-') && digits(8..10)) {
        return false;
    }
    if !(matches!(b.get(10), Some(b'T' | b't')) && digits(11..13) && at(13, b':')) {
        return false;
    }
    if !(digits(14..16) && at(16, b':') && digits(17..19)) {
        return false;
    }
    let mut i = 19;
    if at(i, b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i) {
        Some(b'Z' | b'z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            digits(i + 1..i + 3) && at(i + 3, b':') && digits(i + 4..i + 6) && i + 6 == b.len()
        }
        _ => false,
    }
}

/// `PodExecOptions` / `PodAttachOptions`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamOptions {
    pub(crate) container: Option<String>,
    command: Vec<String>,
    stdin: bool,
    stdout: bool,
    stderr: bool,
    tty: bool,
}

impl StreamOptions {
    /// Decodes and validates the query (`exec` requires a `command`; at
    /// least one of `stdin` / `stdout` / `stderr`).
    pub(crate) fn parse(q: &Query, exec: bool) -> ApiResult<Self> {
        let mut o = Self {
            container: q.container(),
            command: Vec::new(),
            stdin: q.bool("stdin")?,
            stdout: q.bool("stdout")?,
            stderr: q.bool("stderr")?,
            tty: q.bool("tty")?,
        };
        if !(o.stdin || o.stdout || o.stderr) {
            return Err(ApiError::bad_request(
                "you must specify at least 1 of stdin, stdout, stderr",
            ));
        }
        if exec {
            for arg in q.get_all("command") {
                if o.command.len() == MAX_COMMAND_ARGS {
                    return Err(ApiError::bad_request("too many command arguments"));
                }
                o.command.push(arg.to_owned());
            }
            if o.command.is_empty() {
                return Err(ApiError::bad_request(
                    "you must specify at least one command for the container",
                ));
            }
        }
        Ok(o)
    }

    /// Kubelet `/exec` / `/attach` query (`input`, `output`, `error`,
    /// `tty`, `command`…).
    pub(crate) fn kubelet_query(&self) -> String {
        let mut q = String::new();
        for (k, on) in [
            ("input", self.stdin),
            ("output", self.stdout),
            ("error", self.stderr),
            ("tty", self.tty),
        ] {
            if on {
                push_param(&mut q, k, "1");
            }
        }
        for c in &self.command {
            push_param(&mut q, "command", c);
        }
        q
    }
}

/// `PodPortForwardOptions` (`ports`, repeated or comma-separated; optional
/// for SPDY, where ports travel in stream headers).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PortForwardOptions {
    ports: Vec<u16>,
}

impl PortForwardOptions {
    pub(crate) fn parse(q: &Query) -> ApiResult<Self> {
        let mut ports = Vec::new();
        for value in q.get_all("ports") {
            for p in value.split(',') {
                let port = p
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or_else(|| {
                        ApiError::bad_request(format!(
                            "invalid port {p:?}: must be between 1 and 65535, inclusive"
                        ))
                    })?;
                if ports.len() == MAX_PORTS {
                    return Err(ApiError::bad_request("too many ports"));
                }
                ports.push(port);
            }
        }
        Ok(Self { ports })
    }

    /// Kubelet `/portForward` query (`port=a,b`).
    pub(crate) fn kubelet_query(&self) -> String {
        let mut q = String::new();
        if !self.ports.is_empty() {
            let joined = self
                .ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",");
            push_param(&mut q, "port", &joined);
        }
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(raw: &str) -> Query {
        Query::parse(raw).unwrap()
    }

    #[test]
    fn log_options_validate_and_encode() {
        let o = LogOptions::parse(
            &q("container=c&follow=true&tailLines=3&limitBytes=10&timestamps=1&previous=0"),
            "p",
        )
        .unwrap();
        assert_eq!(o.container.as_deref(), Some("c"));
        assert_eq!(
            o.kubelet_query(),
            "follow=true&timestamps=true&tailLines=3&limitBytes=10"
        );
        let o = LogOptions::parse(&q("sinceTime=2024-01-02T03%3A04%3A05Z"), "p").unwrap();
        assert_eq!(o.kubelet_query(), "sinceTime=2024-01-02T03%3A04%3A05Z");
        assert!(LogOptions::parse(&q("sinceTime=2024-01-02T03:04:05.5%2B01:00"), "p").is_ok());
        for (raw, code) in [
            ("tailLines=-1", 422),
            ("limitBytes=0", 422),
            ("sinceSeconds=0", 422),
            ("sinceSeconds=5&sinceTime=2024-01-02T03:04:05Z", 422),
            ("sinceTime=yesterday", 400),
            ("follow=maybe", 400),
            ("tailLines=x", 400),
            ("insecureSkipTLSVerifyBackend=true", 400),
            ("a=%zz", 400),
        ] {
            let e = Query::parse(raw)
                .and_then(|qq| LogOptions::parse(&qq, "p"))
                .unwrap_err();
            assert_eq!(e.code(), code, "{raw}");
        }
    }

    #[test]
    fn stream_options_validate_and_encode() {
        let o = StreamOptions::parse(
            &q("command=sh&command=-c&command=echo+hi%26&stdin=true&stdout=1&tty=t"),
            true,
        )
        .unwrap();
        assert_eq!(
            o.kubelet_query(),
            "input=1&output=1&tty=1&command=sh&command=-c&command=echo%20hi%26"
        );
        assert_eq!(
            StreamOptions::parse(&q("stdout=1"), true)
                .unwrap_err()
                .code(),
            400
        );
        assert_eq!(
            StreamOptions::parse(&q("command=ls"), true)
                .unwrap_err()
                .code(),
            400
        );
        let a = StreamOptions::parse(&q("stdout=1&container=x&command=ignored"), false).unwrap();
        assert_eq!(a.kubelet_query(), "output=1");
        assert_eq!(a.container.as_deref(), Some("x"));
    }

    #[test]
    fn port_forward_options() {
        let o = PortForwardOptions::parse(&q("ports=80,8080&ports=9090")).unwrap();
        assert_eq!(o.kubelet_query(), "port=80%2C8080%2C9090");
        assert_eq!(
            PortForwardOptions::parse(&q("")).unwrap().kubelet_query(),
            ""
        );
        assert!(PortForwardOptions::parse(&q("ports=0")).is_err());
        assert!(PortForwardOptions::parse(&q("ports=70000")).is_err());
    }
}
