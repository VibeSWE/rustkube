//! `PodLogOptions` / `PodExecOptions` / `PodAttachOptions` /
//! `PodPortForwardOptions` query decoding and validation, and their kubelet
//! query encodings (upstream `pod.LogLocation` / `streamParams`).

use rk_admission::ConnectOptions;
use rk_api_core::{PodAttachOptions, PodExecOptions, PodPortForwardOptions};
use rk_api_meta::{Status, Time, TypeMeta};

use super::route::hex;
use crate::error::{ApiError, ApiResult};

/// Longest accepted raw query string (1 MiB, matching upstream Go
/// `http.DefaultMaxHeaderBytes` so long `kubectl exec` commands succeed).
pub const MAX_QUERY_LEN: usize = 1024 * 1024;
/// Most `key=value` pairs accepted in one query.
pub const MAX_QUERY_PAIRS: usize = 256;
/// Most `command` arguments accepted for `exec`.
pub const MAX_COMMAND_ARGS: usize = 128;
/// Most ports accepted for one `portforward` (kubelet WebSocket channel cap).
pub const MAX_PORTS: usize = 127;

/// `apiVersion: v1`, `kind: <kind>`.
pub(crate) fn type_meta(kind: &str) -> TypeMeta {
    TypeMeta {
        api_version: "v1".to_owned(),
        kind: kind.to_owned(),
    }
}

#[cold]
#[inline(never)]
fn admitted_kind_mismatch() -> ApiError {
    ApiError::internal("node proxy: admitted options do not match the route")
}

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

    /// Whether `key` appears at all (upstream `len(url.Query()[key]) != 0`).
    pub(crate) fn has(&self, key: &str) -> bool {
        self.pairs.iter().any(|(k, _)| k == key)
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

    /// Upstream query-parameter conversion
    /// (`runtime.Convert_Slice_string_To_bool`): absent, `0` or `false`
    /// (any case) is `false`; anything else — including a presence-only
    /// flag (`?follow`, `?follow=`) — is `true`. Only the first value counts.
    fn bool(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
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

pub(crate) fn push_param(out: &mut String, k: &str, v: &str) {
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
    since_time: Option<Time>,
    tail_lines: Option<i64>,
    limit_bytes: Option<i64>,
}

impl LogOptions {
    /// Decodes and validates (upstream `ValidatePodLogOptions`, with
    /// `PodLogsQuerySplitStreams` off) the query.
    ///
    /// `insecureSkipTLSVerifyBackend=true` is refused: kubelet serving
    /// certificates are always verified. `sinceTime` is decoded like a
    /// `metav1.Time` query parameter (`time.Parse(time.RFC3339, …)`, `400`
    /// when malformed); an explicit `stream` is a `422` (`stream:
    /// Forbidden: may not be specified`).
    pub(crate) fn parse(q: &Query, pod: &str) -> ApiResult<Self> {
        if q.bool("insecureSkipTLSVerifyBackend") {
            return Err(ApiError::bad_request(
                "insecureSkipTLSVerifyBackend is not supported: kubelet serving certificates are always verified",
            ));
        }
        let since_time = match q.get("sinceTime").filter(|v| !v.is_empty()) {
            Some(t) => Some(Time::parse(t).map_err(|_bad| {
                ApiError::bad_request(format!(
                    "invalid sinceTime {t:?}: expected RFC 3339 (time.RFC3339)"
                ))
            })?),
            None => None,
        };
        let o = Self {
            container: q.container(),
            follow: q.bool("follow"),
            previous: q.bool("previous"),
            timestamps: q.bool("timestamps"),
            since_seconds: q.int("sinceSeconds")?,
            since_time,
            tail_lines: q.int("tailLines")?,
            limit_bytes: q.int("limitBytes")?,
        };
        if q.has("stream") {
            return Err(invalid_log_options(
                pod,
                "stream: Forbidden: may not be specified",
            ));
        }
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
            // Upstream `opts.SinceTime.Format(time.RFC3339)` (UTC seconds).
            let mut buf = Vec::with_capacity(20);
            t.write_rfc3339(&mut buf);
            push_param(&mut q, "sinceTime", &String::from_utf8_lossy(&buf));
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
            stdin: q.bool("stdin"),
            stdout: q.bool("stdout"),
            stderr: q.bool("stderr"),
            tty: q.bool("tty"),
        };
        if exec {
            for arg in q.get_all("command") {
                if o.command.len() == MAX_COMMAND_ARGS {
                    return Err(ApiError::bad_request("too many command arguments"));
                }
                o.command.push(arg.to_owned());
            }
        }
        o.validate(exec)?;
        Ok(o)
    }

    fn validate(&self, exec: bool) -> ApiResult<()> {
        if !(self.stdin || self.stdout || self.stderr) {
            return Err(ApiError::bad_request(
                "you must specify at least 1 of stdin, stdout, stderr",
            ));
        }
        if exec && self.command.is_empty() {
            return Err(ApiError::bad_request(
                "you must specify at least one command for the container",
            ));
        }
        if self.command.len() > MAX_COMMAND_ARGS {
            return Err(ApiError::bad_request("too many command arguments"));
        }
        Ok(())
    }

    /// The `CONNECT` admission object: `PodExecOptions` (`exec`) or
    /// `PodAttachOptions`, with every decoded field.
    pub(crate) fn to_connect(&self, exec: bool) -> ConnectOptions {
        let container = self.container.clone().unwrap_or_default();
        if exec {
            ConnectOptions::PodExec(PodExecOptions {
                type_meta: type_meta("PodExecOptions"),
                stdin: self.stdin,
                stdout: self.stdout,
                stderr: self.stderr,
                tty: self.tty,
                container,
                command: Some(self.command.clone()),
            })
        } else {
            ConnectOptions::PodAttach(PodAttachOptions {
                type_meta: type_meta("PodAttachOptions"),
                stdin: self.stdin,
                stdout: self.stdout,
                stderr: self.stderr,
                tty: self.tty,
                container,
            })
        }
    }

    /// The admitted (possibly mutated) options, re-validated like the query.
    pub(crate) fn from_connect(o: ConnectOptions) -> ApiResult<Self> {
        let (exec, out) = match o {
            ConnectOptions::PodExec(e) => (
                true,
                Self {
                    container: Some(e.container).filter(|c| !c.is_empty()),
                    command: e.command.unwrap_or_default(),
                    stdin: e.stdin,
                    stdout: e.stdout,
                    stderr: e.stderr,
                    tty: e.tty,
                },
            ),
            ConnectOptions::PodAttach(a) => (
                false,
                Self {
                    container: Some(a.container).filter(|c| !c.is_empty()),
                    command: Vec::new(),
                    stdin: a.stdin,
                    stdout: a.stdout,
                    stderr: a.stderr,
                    tty: a.tty,
                },
            ),
            _ => return Err(admitted_kind_mismatch()),
        };
        out.validate(exec)?;
        Ok(out)
    }

    /// The channel set of this exchange (stream translation).
    pub(crate) const fn channels(&self) -> rk_stream::StreamOptions {
        rk_stream::StreamOptions {
            stdin: self.stdin,
            stdout: self.stdout,
            stderr: self.stderr,
            tty: self.tty,
        }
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
    pub(crate) ports: Vec<u16>,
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

    /// The `CONNECT` admission object (`PodPortForwardOptions`).
    pub(crate) fn to_connect(&self) -> ConnectOptions {
        ConnectOptions::PodPortForward(PodPortForwardOptions {
            type_meta: type_meta("PodPortForwardOptions"),
            ports: self.ports.iter().map(|&p| i32::from(p)).collect(),
        })
    }

    /// The admitted (possibly mutated) ports, re-validated like the query.
    pub(crate) fn from_connect(o: ConnectOptions) -> ApiResult<Self> {
        let ConnectOptions::PodPortForward(o) = o else {
            return Err(admitted_kind_mismatch());
        };
        if o.ports.len() > MAX_PORTS {
            return Err(ApiError::bad_request("too many ports"));
        }
        let ports = o
            .ports
            .iter()
            .map(|&p| {
                u16::try_from(p).ok().filter(|&p| p != 0).ok_or_else(|| {
                    ApiError::bad_request(format!(
                        "invalid port {p}: must be between 1 and 65535, inclusive"
                    ))
                })
            })
            .collect::<ApiResult<Vec<u16>>>()?;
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
        // Offsets are normalised to UTC seconds, like `Format(time.RFC3339)`.
        let o = LogOptions::parse(&q("sinceTime=2024-01-02T03:04:05.5%2B01:00"), "p").unwrap();
        assert_eq!(o.kubelet_query(), "sinceTime=2024-01-02T02%3A04%3A05Z");
        // Presence-only and non-`false` values are `true`
        // (`Convert_Slice_string_To_bool`); `0` / `false` are `false`.
        for (raw, follow) in [
            ("follow", true),
            ("follow=", true),
            ("follow=maybe", true),
            ("follow=TRUE", true),
            ("follow=0", false),
            ("follow=FaLsE", false),
            ("", false),
        ] {
            let o = LogOptions::parse(&q(raw), "p").unwrap();
            assert_eq!(o.follow, follow, "{raw}");
        }
        for (raw, code) in [
            ("tailLines=-1", 422),
            ("limitBytes=0", 422),
            ("sinceSeconds=0", 422),
            ("sinceSeconds=5&sinceTime=2024-01-02T03:04:05Z", 422),
            ("stream=All", 422),
            ("stream=", 422),
            ("sinceTime=yesterday", 400),
            ("sinceTime=2024-01-02", 400),
            ("tailLines=x", 400),
            ("insecureSkipTLSVerifyBackend=true", 400),
            ("insecureSkipTLSVerifyBackend", 400),
            ("a=%zz", 400),
        ] {
            let e = Query::parse(raw)
                .and_then(|qq| LogOptions::parse(&qq, "p"))
                .unwrap_err();
            assert_eq!(e.code(), code, "{raw}");
        }
        let e = LogOptions::parse(&q("stream=Stdout"), "p").unwrap_err();
        assert_eq!(
            e.message(),
            "PodLogOptions \"p\" is invalid: stream: Forbidden: may not be specified"
        );
        assert!(q("dryRun=All&x=1").has("dryRun"));
        assert!(q("dryRun").has("dryRun"));
        assert!(!q("dryrun=All").has("dryRun"));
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
        // Presence-only flags (`?stdout`) are `true`.
        let p = StreamOptions::parse(&q("stdout&command=ls"), true).unwrap();
        assert_eq!(p.kubelet_query(), "output=1&command=ls");
        let a = StreamOptions::parse(&q("stdout=1&container=x&command=ignored"), false).unwrap();
        assert_eq!(a.kubelet_query(), "output=1");
        assert_eq!(a.container.as_deref(), Some("x"));
    }

    #[test]
    fn connect_options_round_trip_and_revalidate() {
        let o =
            StreamOptions::parse(&q("command=ls&command=-l&stdout=1&container=c"), true).unwrap();
        let mut c = o.to_connect(true);
        let ConnectOptions::PodExec(e) = &c else {
            panic!("{c:?}")
        };
        assert_eq!(e.type_meta.kind, "PodExecOptions");
        assert_eq!(e.type_meta.api_version, "v1");
        assert_eq!(
            e.command.as_deref(),
            Some(&["ls".to_owned(), "-l".to_owned()][..])
        );
        assert_eq!(e.container, "c");
        assert!(e.stdout && !e.stdin);
        assert_eq!(StreamOptions::from_connect(c.clone()).unwrap(), o);
        if let ConnectOptions::PodExec(e) = &mut c {
            e.command = Some(Vec::new());
        }
        assert_eq!(StreamOptions::from_connect(c).unwrap_err().code(), 400);
        let a = StreamOptions::parse(&q("stdin=1"), false).unwrap();
        let ConnectOptions::PodAttach(mut pa) = a.to_connect(false) else {
            panic!("attach")
        };
        assert!(pa.container.is_empty());
        pa.container = "b".to_owned();
        let back = StreamOptions::from_connect(ConnectOptions::PodAttach(pa.clone())).unwrap();
        assert_eq!(back.container.as_deref(), Some("b"));
        pa.stdin = false;
        assert!(StreamOptions::from_connect(ConnectOptions::PodAttach(pa)).is_err());

        let p = PortForwardOptions::parse(&q("ports=80,443")).unwrap();
        let ConnectOptions::PodPortForward(mut pf) = p.to_connect() else {
            panic!("pf")
        };
        assert_eq!(pf.ports, [80, 443]);
        pf.ports.push(8080);
        let back = PortForwardOptions::from_connect(ConnectOptions::PodPortForward(pf.clone()));
        assert_eq!(back.unwrap().ports, [80, 443, 8080]);
        for bad in [0, -1, 65536] {
            let mut pf = pf.clone();
            pf.ports = vec![bad];
            assert!(PortForwardOptions::from_connect(ConnectOptions::PodPortForward(pf)).is_err());
        }
        assert!(PortForwardOptions::from_connect(p.to_connect()).is_ok());
        assert!(StreamOptions::from_connect(p.to_connect()).is_err());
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
