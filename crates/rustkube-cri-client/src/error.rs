//! Compact cold-path CRI error (`8 B` boxed pointer, AGENTS.md template 2)
//! and its mapping onto [`rk_kubelet::ErrorKind`].

use core::fmt;
use std::time::Duration;

use rk_kubelet::ErrorKind;
use tonic::Code;

#[derive(Debug)]
struct Inner {
    /// gRPC status code (`DeadlineExceeded` for a local deadline).
    code: Code,
    /// RPC method path (`/runtime.v1.RuntimeService/...`) or operation.
    method: &'static str,
    detail: String,
}

/// A failed CRI call: one boxed pointer so `Result<T, CriError>` stays small.
pub struct CriError(Box<Inner>);

const _: () = assert!(core::mem::size_of::<CriError>() <= 24);
const _: () = assert!(core::mem::size_of::<Result<(), CriError>>() <= 24);

impl CriError {
    /// Error with gRPC `code` from `method`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(code: Code, method: &'static str, detail: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            code,
            method,
            detail: detail.into(),
        }))
    }

    /// From a received gRPC status.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn status(method: &'static str, s: &tonic::Status) -> Self {
        Self::new(s.code(), method, s.message())
    }

    /// The local deadline of `method` elapsed.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn timeout(method: &'static str, after: Duration) -> Self {
        Self::new(
            Code::DeadlineExceeded,
            method,
            format!("context deadline exceeded after {after:?}"),
        )
    }

    /// This error with every credential secret of `auth` and any
    /// `Basic` / `Bearer` token scrubbed from its detail
    /// ([`rk_kubelet::runtime::redact_credentials`]): a runtime's pull error
    /// may echo the request's credential, and the detail reaches pod Events
    /// and container status messages.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn redacted(mut self, auth: Option<&rk_kubelet::runtime::RegistryAuth>) -> Self {
        self.0.detail = rk_kubelet::runtime::redact_credentials(&self.0.detail, auth);
        self
    }

    /// gRPC code.
    #[must_use]
    pub fn code(&self) -> Code {
        self.0.code
    }

    /// Method path.
    #[must_use]
    pub fn method(&self) -> &'static str {
        self.0.method
    }

    /// Detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// `true` for `NotFound`.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.0.code == Code::NotFound
    }

    /// The kubelet error category of this failure.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self.0.code {
            Code::NotFound => ErrorKind::NotFound,
            Code::DeadlineExceeded => ErrorKind::Timeout,
            Code::InvalidArgument => ErrorKind::Invalid,
            Code::Unimplemented => ErrorKind::Unsupported,
            _ => ErrorKind::Runtime,
        }
    }
}

impl fmt::Debug for CriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for CriError {
    /// Upstream `grpc-go` wording: `<method>: rpc error: code = <Code> desc = <detail>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: rpc error: code = {:?} desc = {}",
            self.0.method, self.0.code, self.0.detail
        )
    }
}

impl std::error::Error for CriError {}

impl From<CriError> for rk_kubelet::Error {
    #[cold]
    #[inline(never)]
    fn from(e: CriError) -> Self {
        Self::new(e.kind(), e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_codes_to_kubelet_kinds() {
        let cases = [
            (Code::NotFound, ErrorKind::NotFound),
            (Code::DeadlineExceeded, ErrorKind::Timeout),
            (Code::InvalidArgument, ErrorKind::Invalid),
            (Code::Unimplemented, ErrorKind::Unsupported),
            (Code::Unavailable, ErrorKind::Runtime),
            (Code::Internal, ErrorKind::Runtime),
        ];
        for (code, kind) in cases {
            let e = CriError::new(code, "/runtime.v1.RuntimeService/Version", "x");
            assert_eq!(rk_kubelet::Error::from(e).kind(), kind, "{code:?}");
        }
        let e = CriError::new(Code::NotFound, "/m", "gone");
        assert_eq!(e.to_string(), "/m: rpc error: code = NotFound desc = gone");
    }

    /// Astra R3 P2-3: an authenticated pull error echoing the credential
    /// is scrubbed (password, base64 pair, bearer token).
    #[test]
    fn redacted_scrubs_credential_material() {
        let auth = rk_kubelet::runtime::RegistryAuth {
            username: "robot".to_owned(),
            password: "hunter2-pw".to_owned(),
            auth: String::new(),
            server_address: String::new(),
            identity_token: String::new(),
            registry_token: "rt.tok.en".to_owned(),
        };
        let e = CriError::new(
            Code::Unauthenticated,
            "/runtime.v1.ImageService/PullImage",
            "denied: password=hunter2-pw token=rt.tok.en auth=cm9ib3Q6aHVudGVyMi1wdw== Bearer abc.def",
        )
        .redacted(Some(&auth));
        let shown = e.to_string();
        for leak in ["hunter2", "rt.tok.en", "cm9ib3Q6aHVudGVyMi1wdw", "abc.def"] {
            assert!(!shown.contains(leak), "{leak}: {shown}");
        }
        assert_eq!(e.code(), Code::Unauthenticated);
        assert!(shown.contains("denied"), "{shown}");
    }
}
