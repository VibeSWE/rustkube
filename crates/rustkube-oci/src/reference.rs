//! Strict OCI Distribution image reference parser & Docker Hub normalizer.
//!
//! Normalizes shorthand Docker Hub references (`nginx`, `user/repo:tag`,
//! `docker.io/nginx`) to canonical `registry-1.docker.io/library/...` form
//! while enforcing OCI Distribution v1.1 grammar and rejecting path traversal,
//! query/fragment injection, control characters, and malformed hosts/tags/digests.

use core::fmt;
use core::str::FromStr;

use crate::digest::Digest;
use crate::error::{Error, Result};

/// Canonical registry host for Docker Hub.
pub const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";
/// Default repository namespace for official Docker Hub images.
pub const DOCKER_HUB_DEFAULT_NAMESPACE: &str = "library";
/// Default tag when neither a tag nor a digest is supplied.
pub const DEFAULT_TAG: &str = "latest";
/// Maximum total length of an OCI image reference string.
pub const MAX_REFERENCE_LEN: usize = 1024;
/// Maximum tag length per OCI Distribution Spec (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`).
pub const MAX_TAG_LEN: usize = 128;

/// Parsed, validated, and normalized OCI image reference.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ImageReference {
    /// Canonical registry host with optional `:port` (e.g., `registry-1.docker.io`, `localhost:5000`, `ghcr.io`).
    registry: String,
    /// Validated repository path (e.g., `library/nginx`, `org/app`, `pause`).
    repository: String,
    /// Optional tag (`Some("latest")` when neither tag nor digest was supplied).
    tag: Option<String>,
    /// Optional immutable SHA-256 digest pin.
    digest: Option<Digest>,
}

impl ImageReference {
    /// Parses and normalizes an OCI image reference string.
    ///
    /// Examples:
    /// * `nginx` -> `registry-1.docker.io/library/nginx:latest`
    /// * `user/repo:v1` -> `registry-1.docker.io/user/repo:v1`
    /// * `localhost:5000/app:v1` -> `localhost:5000/app:v1`
    /// * `ghcr.io/org/img@sha256:...` -> `ghcr.io/org/img@sha256:...`
    /// * `registry.k8s.io/pause:3.10` -> `registry.k8s.io/pause:3.10`
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty() {
            return Err(Error::invalid_reference(
                input,
                "reference must not be empty",
            ));
        }
        if input.len() > MAX_REFERENCE_LEN {
            return Err(Error::invalid_reference(
                input,
                "reference exceeds 1024 byte limit",
            ));
        }
        if input.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'<' | b'>' | b'"')
        }) {
            return Err(Error::invalid_reference(
                input,
                "reference contains forbidden whitespace, control, or URI-injection characters",
            ));
        }
        if input.contains("://") {
            return Err(Error::invalid_reference(
                input,
                "reference must not include a URL scheme (e.g. `https://`)",
            ));
        }

        // Split optional `@digest` suffix (at most one `@`).
        let (name_and_tag, digest) = if let Some((left, right)) = input.split_once('@') {
            if right.contains('@') {
                return Err(Error::invalid_reference(
                    input,
                    "reference must contain at most one `@digest` separator",
                ));
            }
            let parsed = Digest::parse(right).map_err(|err| {
                Error::invalid_reference(input, format!("invalid pinned digest: {err}"))
            })?;
            (left, Some(parsed))
        } else {
            (input, None)
        };

        if name_and_tag.is_empty() {
            return Err(Error::invalid_reference(
                input,
                "repository name before `@` must not be empty",
            ));
        }

        // Split optional `:tag` ONLY after the last `/` so registry `:port` is preserved.
        let last_slash = name_and_tag.rfind('/');
        let (name_part, explicit_tag) = match name_and_tag.rfind(':') {
            Some(colon_idx) if last_slash.is_none_or(|slash_idx| colon_idx > slash_idx) => {
                let Some(repo_part) = name_and_tag.get(..colon_idx) else {
                    return Err(Error::invalid_reference(input, "malformed tag split"));
                };
                let Some(tag_part) = name_and_tag.get(colon_idx + 1..) else {
                    return Err(Error::invalid_reference(input, "empty tag after `:`"));
                };
                validate_tag(tag_part, input)?;
                (repo_part, Some(tag_part.to_owned()))
            }
            _ => (name_and_tag, None),
        };

        // Split optional registry host from repository path.
        let (raw_registry, raw_repo) = split_registry_and_repo(name_part, input)?;

        let (registry, is_docker_hub) = normalize_registry(raw_registry, input)?;
        validate_repository(raw_repo, input)?;

        let repository = if is_docker_hub && !raw_repo.contains('/') {
            format!("{DOCKER_HUB_DEFAULT_NAMESPACE}/{raw_repo}")
        } else {
            raw_repo.to_owned()
        };

        let tag = match (explicit_tag, digest) {
            (Some(t), _) => Some(t),
            (None, Some(_)) => None,
            (None, None) => Some(DEFAULT_TAG.to_owned()),
        };

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Canonical registry host (with optional `:port`).
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Validated repository path (including `library/` for Docker Hub official images).
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Optional tag.
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Optional immutable SHA-256 digest pin.
    #[must_use]
    pub const fn digest(&self) -> Option<Digest> {
        self.digest
    }

    /// Returns the OCI Distribution manifest reference segment for `/v2/<repo>/manifests/<ref>`.
    ///
    /// Prefers the immutable digest when both a tag and digest are present.
    #[must_use]
    pub fn manifest_reference(&self) -> String {
        if let Some(d) = self.digest {
            d.as_canonical_string()
        } else if let Some(ref t) = self.tag {
            t.clone()
        } else {
            DEFAULT_TAG.to_owned()
        }
    }

    /// Returns `true` if this reference targets Docker Hub (`registry-1.docker.io`).
    #[must_use]
    pub fn is_docker_hub(&self) -> bool {
        self.registry == DOCKER_HUB_REGISTRY
    }

    /// Canonical normalized string form (`<registry>/<repository>[:<tag>][@<digest>]`).
    #[must_use]
    pub fn canonical(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(ref tag) = self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

impl FromStr for ImageReference {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

fn split_registry_and_repo<'a>(
    name_part: &'a str,
    original: &str,
) -> Result<(Option<&'a str>, &'a str)> {
    if name_part.is_empty() {
        return Err(Error::invalid_reference(
            original,
            "repository name must not be empty",
        ));
    }
    if name_part.starts_with('/') || name_part.ends_with('/') {
        return Err(Error::invalid_reference(
            original,
            "reference must not start or end with `/`",
        ));
    }
    let Some((first, rest)) = name_part.split_once('/') else {
        return Ok((None, name_part));
    };
    let looks_like_registry =
        first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost");
    if looks_like_registry {
        if rest.is_empty() {
            return Err(Error::invalid_reference(
                original,
                "repository path after registry host must not be empty",
            ));
        }
        Ok((Some(first), rest))
    } else {
        Ok((None, name_part))
    }
}

fn normalize_registry(raw: Option<&str>, original: &str) -> Result<(String, bool)> {
    let Some(host_port) = raw else {
        return Ok((DOCKER_HUB_REGISTRY.to_owned(), true));
    };
    validate_registry_host_port(host_port, original)?;
    let lower = host_port.to_ascii_lowercase();
    if is_docker_hub_alias(&lower) {
        Ok((DOCKER_HUB_REGISTRY.to_owned(), true))
    } else {
        Ok((lower, false))
    }
}

/// Returns `true` for standard Docker Hub host aliases.
#[must_use]
pub fn is_docker_hub_alias(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "docker.io"
            | "index.docker.io"
            | "registry-1.docker.io"
            | "registry.hub.docker.com"
            | "docker.io:443"
            | "index.docker.io:443"
            | "registry-1.docker.io:443"
    )
}

fn validate_registry_host_port(host_port: &str, original: &str) -> Result<()> {
    if host_port.is_empty() || host_port == "." || host_port == ".." {
        return Err(Error::invalid_reference(
            original,
            "invalid registry hostname",
        ));
    }

    // Handle IPv6 bracketed literal `[::1]` or `[::1]:5000`.
    let (host, port_opt) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(Error::invalid_reference(
                original,
                "unterminated IPv6 bracket in registry host",
            ));
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(Error::invalid_reference(
                original,
                "invalid IPv6 literal in registry host",
            ));
        }
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(Error::invalid_reference(
                original,
                "unexpected characters after IPv6 registry host",
            ));
        };
        (ipv6, port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            return Err(Error::invalid_reference(
                original,
                "IPv6 registry hosts must be enclosed in brackets `[...]`",
            ));
        }
        (h, Some(p))
    } else {
        (host_port, None)
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::invalid_reference(
                original,
                "registry port must be numeric",
            ));
        }
        let port: u16 = port_str.parse().map_err(|err| {
            Error::invalid_reference(
                original,
                format!("registry port must fit in 1..=65535: {err}"),
            )
        })?;
        if port == 0 {
            return Err(Error::invalid_reference(
                original,
                "registry port must be non-zero",
            ));
        }
    }

    if !host_port.starts_with('[') {
        validate_dns_host(host, original)?;
    }

    Ok(())
}

fn validate_dns_host(host: &str, original: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(Error::invalid_reference(
            original,
            "registry hostname length must be 1..=253",
        ));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::invalid_reference(
                original,
                "registry hostname contains an empty or overlong DNS label",
            ));
        }
        let bytes = label.as_bytes();
        let starts_alnum = bytes.first().is_some_and(u8::is_ascii_alphanumeric);
        let ends_alnum = bytes.last().is_some_and(u8::is_ascii_alphanumeric);
        if !starts_alnum || !ends_alnum {
            return Err(Error::invalid_reference(
                original,
                "registry DNS labels must start and end with ASCII alphanumeric characters",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(Error::invalid_reference(
                original,
                "registry hostname contains invalid characters",
            ));
        }
    }
    Ok(())
}

/// Validates OCI Distribution repository grammar:
/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*`
/// while explicitly forbidding `.`, `..`, empty segments, and uppercase letters.
fn validate_repository(repo: &str, original: &str) -> Result<()> {
    if repo.is_empty() || repo.len() > 256 {
        return Err(Error::invalid_reference(
            original,
            "repository path must be 1..=256 bytes",
        ));
    }
    for segment in repo.split('/') {
        if segment.is_empty() {
            return Err(Error::invalid_reference(
                original,
                "repository path contains an empty segment (`//`)",
            ));
        }
        if segment == "." || segment == ".." {
            return Err(Error::invalid_reference(
                original,
                "repository path must not contain `.` or `..` traversal segments",
            ));
        }
        validate_repo_segment(segment, original)?;
    }
    Ok(())
}

fn validate_repo_segment(segment: &str, original: &str) -> Result<()> {
    let bytes = segment.as_bytes();
    if !bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(Error::invalid_reference(
            original,
            "repository path segment must start with lowercase ASCII alphanumeric",
        ));
    }
    if !bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(Error::invalid_reference(
            original,
            "repository path segment must end with lowercase ASCII alphanumeric",
        ));
    }

    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            idx += 1;
            continue;
        }
        // Valid separators between alphanumeric runs: `.`, `_`, `__`, or `-+`.
        if b == b'.' {
            idx += 1;
        } else if b == b'_' {
            idx += 1;
            if bytes.get(idx) == Some(&b'_') {
                idx += 1;
            }
        } else if b == b'-' {
            while bytes.get(idx) == Some(&b'-') {
                idx += 1;
            }
        } else {
            return Err(Error::invalid_reference(
                original,
                "repository path contains disallowed character (only lowercase [a-z0-9._-/] allowed)",
            ));
        }
        // Every separator MUST be immediately followed by an alphanumeric character
        // (forbids `..`, `___`, `.-`, `_.`, etc.).
        if !bytes
            .get(idx)
            .is_some_and(|next| next.is_ascii_lowercase() || next.is_ascii_digit())
        {
            return Err(Error::invalid_reference(
                original,
                "repository path contains invalid consecutive separators",
            ));
        }
    }
    Ok(())
}

fn validate_tag(tag: &str, original: &str) -> Result<()> {
    if tag.is_empty() || tag.len() > MAX_TAG_LEN {
        return Err(Error::invalid_reference(
            original,
            "tag length must be 1..=128 bytes",
        ));
    }
    let bytes = tag.as_bytes();
    if !bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(Error::invalid_reference(
            original,
            "tag must start with ASCII alphanumeric or `_`",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
    {
        return Err(Error::invalid_reference(
            original,
            "tag contains invalid characters (allowed: [a-zA-Z0-9._-])",
        ));
    }
    Ok(())
}
