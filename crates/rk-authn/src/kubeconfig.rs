//! Stock `kubectl`-compatible admin kubeconfig generation, YAML parsing, and verification.

use core::fmt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rk_client_api::{GROUP_SYSTEM_MASTERS, Identity};
use zeroize::Zeroizing;

use crate::ca::{ClusterCa, DEFAULT_LEAF_VALIDITY_SECS, LeafCertSpec, write_secret_file_atomic};
use crate::clock::Clock;
use crate::der;
use crate::error::{AuthError, AuthResult};
use crate::x509::{CaBundle, X509Authenticator};

/// Default admin client certificate Common Name (`CN=rustkube-admin`).
pub const DEFAULT_ADMIN_CN: &str = "rustkube-admin";
/// Default kubeconfig cluster name.
pub const DEFAULT_CLUSTER_NAME: &str = "rustkube";
/// Default kubeconfig context name.
pub const DEFAULT_CONTEXT_NAME: &str = "rustkube-admin@rustkube";

/// Customization options for generating a `kubectl`-compatible admin kubeconfig.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminKubeconfigOptions {
    /// Kubeconfig cluster entry name (default `"rustkube"`).
    pub cluster_name: String,
    /// Kubeconfig context entry name (default `"rustkube-admin@rustkube"`).
    pub context_name: String,
    /// Kubeconfig user entry name (default `"rustkube-admin"`).
    pub user_name: String,
    /// Client certificate `Subject CN` (default `"rustkube-admin"`).
    pub common_name: String,
    /// Client certificate `Subject O` groups (default `["system:masters"]`).
    pub organizations: Vec<String>,
    /// Client certificate validity in seconds (default 1 year).
    pub validity_secs: u64,
}

impl Default for AdminKubeconfigOptions {
    fn default() -> Self {
        Self {
            cluster_name: DEFAULT_CLUSTER_NAME.to_owned(),
            context_name: DEFAULT_CONTEXT_NAME.to_owned(),
            user_name: DEFAULT_ADMIN_CN.to_owned(),
            common_name: DEFAULT_ADMIN_CN.to_owned(),
            organizations: vec![GROUP_SYSTEM_MASTERS.to_owned()],
            validity_secs: DEFAULT_LEAF_VALIDITY_SECS,
        }
    }
}

/// Complete `kubectl`-compatible admin kubeconfig with inline CA, client cert, and key.
pub struct AdminKubeconfig {
    /// Cluster name in `clusters[].name`.
    pub cluster_name: String,
    /// API server HTTPS URL (e.g. `https://127.0.0.1:6443`).
    pub server_url: String,
    /// Context name in `contexts[].name` and `current-context`.
    pub context_name: String,
    /// User name in `users[].name`.
    pub user_name: String,
    /// Inline Cluster CA certificate PEM.
    pub ca_cert_pem: String,
    /// Inline client certificate PEM.
    pub client_cert_pem: String,
    /// Inline client PKCS#8 private key PEM (zeroized on drop).
    pub client_key_pem: Zeroizing<String>,
}

impl fmt::Debug for AdminKubeconfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminKubeconfig")
            .field("cluster_name", &self.cluster_name)
            .field("server_url", &self.server_url)
            .field("context_name", &self.context_name)
            .field("user_name", &self.user_name)
            .field("client_key_pem", &"[REDACTED]")
            .finish()
    }
}

impl AdminKubeconfig {
    /// Generates a stock admin kubeconfig (`CN=rustkube-admin`, `O=system:masters`)
    /// signed by `ca` for `server_url`.
    pub fn generate(ca: &ClusterCa, server_url: &str, clock: &dyn Clock) -> AuthResult<Self> {
        Self::generate_with_options(ca, server_url, &AdminKubeconfigOptions::default(), clock)
    }

    /// Generates an admin kubeconfig with explicit naming/group/validity options.
    pub fn generate_with_options(
        ca: &ClusterCa,
        server_url: &str,
        options: &AdminKubeconfigOptions,
        clock: &dyn Clock,
    ) -> AuthResult<Self> {
        validate_server_url(server_url)?;
        validate_yaml_scalar("cluster_name", &options.cluster_name)?;
        validate_yaml_scalar("context_name", &options.context_name)?;
        validate_yaml_scalar("user_name", &options.user_name)?;

        let spec = LeafCertSpec::client(&options.common_name, options.organizations.clone())
            .with_validity_secs(options.validity_secs);
        let signed = ca.sign_leaf(&spec, clock)?;

        Ok(Self {
            cluster_name: options.cluster_name.clone(),
            server_url: server_url.to_owned(),
            context_name: options.context_name.clone(),
            user_name: options.user_name.clone(),
            ca_cert_pem: ca.cert_pem().to_owned(),
            client_cert_pem: signed.cert_pem,
            client_key_pem: signed.key_pem,
        })
    }

    /// Renders a stock `kubectl`-compatible YAML kubeconfig (`apiVersion: v1`, `kind: Config`).
    pub fn to_yaml(&self) -> AuthResult<Zeroizing<String>> {
        validate_server_url(&self.server_url)?;
        validate_yaml_scalar("cluster_name", &self.cluster_name)?;
        validate_yaml_scalar("context_name", &self.context_name)?;
        validate_yaml_scalar("user_name", &self.user_name)?;

        let ca_b64 = B64_STANDARD.encode(self.ca_cert_pem.as_bytes());
        let cert_b64 = B64_STANDARD.encode(self.client_cert_pem.as_bytes());
        let key_b64 = Zeroizing::new(B64_STANDARD.encode(self.client_key_pem.as_bytes()));

        let mut yaml = Zeroizing::new(String::with_capacity(
            ca_b64.len() + cert_b64.len() + key_b64.len() + 416,
        ));
        yaml.push_str("apiVersion: v1\n");
        yaml.push_str("kind: Config\n");
        yaml.push_str("current-context: ");
        push_yaml_quoted(&mut yaml, &self.context_name);
        yaml.push('\n');
        yaml.push_str("clusters:\n");
        yaml.push_str("- name: ");
        push_yaml_quoted(&mut yaml, &self.cluster_name);
        yaml.push('\n');
        yaml.push_str("  cluster:\n");
        yaml.push_str("    server: ");
        push_yaml_quoted(&mut yaml, &self.server_url);
        yaml.push('\n');
        yaml.push_str("    certificate-authority-data: ");
        yaml.push_str(&ca_b64);
        yaml.push('\n');
        yaml.push_str("contexts:\n");
        yaml.push_str("- name: ");
        push_yaml_quoted(&mut yaml, &self.context_name);
        yaml.push('\n');
        yaml.push_str("  context:\n");
        yaml.push_str("    cluster: ");
        push_yaml_quoted(&mut yaml, &self.cluster_name);
        yaml.push('\n');
        yaml.push_str("    user: ");
        push_yaml_quoted(&mut yaml, &self.user_name);
        yaml.push('\n');
        yaml.push_str("users:\n");
        yaml.push_str("- name: ");
        push_yaml_quoted(&mut yaml, &self.user_name);
        yaml.push('\n');
        yaml.push_str("  user:\n");
        yaml.push_str("    client-certificate-data: ");
        yaml.push_str(&cert_b64);
        yaml.push('\n');
        yaml.push_str("    client-key-data: ");
        yaml.push_str(&key_b64);
        yaml.push('\n');

        Ok(yaml)
    }

    /// Atomically writes this kubeconfig YAML to `path` with `0o600` permissions.
    pub fn write_atomic(&self, path: &Path) -> AuthResult<()> {
        let yaml = self.to_yaml()?;
        write_secret_file_atomic(path, yaml.as_bytes())
    }

    /// Parses a `kubectl` kubeconfig YAML document, resolving `current-context`
    /// to its exact matching `cluster` and `user` entries.
    pub fn parse_yaml(yaml: &str) -> AuthResult<Self> {
        let doc = scan_kubeconfig_yaml(yaml)?;
        if doc.api_version.as_deref() != Some("v1") || doc.kind.as_deref() != Some("Config") {
            return Err(AuthError::invalid_kubeconfig(
                "kubeconfig must declare apiVersion: v1 and kind: Config",
            ));
        }

        let current_context = doc
            .current_context
            .ok_or_else(|| AuthError::invalid_kubeconfig("missing current-context"))?;

        let ctx = doc
            .contexts
            .iter()
            .find(|c| c.name.as_deref() == Some(current_context.as_str()))
            .ok_or_else(|| {
                AuthError::invalid_kubeconfig(format!(
                    "current-context {current_context:?} not found in contexts"
                ))
            })?;

        let cluster_name = ctx
            .cluster
            .clone()
            .ok_or_else(|| AuthError::invalid_kubeconfig("active context missing cluster"))?;
        let user_name = ctx
            .user
            .clone()
            .ok_or_else(|| AuthError::invalid_kubeconfig("active context missing user"))?;

        let cluster = doc
            .clusters
            .iter()
            .find(|c| c.name.as_deref() == Some(cluster_name.as_str()))
            .ok_or_else(|| {
                AuthError::invalid_kubeconfig(format!(
                    "cluster {cluster_name:?} referenced by current-context not found in clusters"
                ))
            })?;
        let user = doc
            .users
            .iter()
            .find(|u| u.name.as_deref() == Some(user_name.as_str()))
            .ok_or_else(|| {
                AuthError::invalid_kubeconfig(format!(
                    "user {user_name:?} referenced by current-context not found in users"
                ))
            })?;

        let server_url = cluster
            .server
            .clone()
            .ok_or_else(|| AuthError::invalid_kubeconfig("missing clusters[].cluster.server"))?;
        validate_server_url(&server_url)?;

        let ca_cert_pem = decode_b64_utf8(
            cluster.ca_b64.as_deref().ok_or_else(|| {
                AuthError::invalid_kubeconfig("missing certificate-authority-data")
            })?,
            "certificate-authority-data",
        )?;
        let client_cert_pem = decode_b64_utf8(
            user.cert_b64
                .as_deref()
                .ok_or_else(|| AuthError::invalid_kubeconfig("missing client-certificate-data"))?,
            "client-certificate-data",
        )?;
        let key_b64_str = user
            .key_b64
            .as_ref()
            .ok_or_else(|| AuthError::invalid_kubeconfig("missing client-key-data"))?;
        let key_bytes = Zeroizing::new(
            B64_STANDARD
                .decode(key_b64_str.as_bytes())
                .map_err(|_err| {
                    AuthError::invalid_kubeconfig("invalid base64 in client-key-data")
                })?,
        );
        let client_key_pem =
            Zeroizing::new(String::from_utf8(key_bytes.to_vec()).map_err(|_err| {
                AuthError::invalid_kubeconfig("client-key-data is not valid UTF-8")
            })?);

        Ok(Self {
            cluster_name,
            server_url,
            context_name: current_context,
            user_name,
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
        })
    }

    /// Cryptographically verifies the embedded client cert against the embedded CA
    /// and confirms the private key matches the client certificate's public key.
    pub fn verify(&self, clock: &dyn Clock) -> AuthResult<Identity> {
        let bundle = CaBundle::from_pem(&self.ca_cert_pem)?;
        let authn = X509Authenticator::new(bundle);
        let identity = authn.authenticate_pem_chain(&self.client_cert_pem, clock)?;

        let cert_blocks = der::decode_pem_all(&self.client_cert_pem, "CERTIFICATE")?;
        let leaf_der = cert_blocks
            .first()
            .ok_or_else(|| AuthError::invalid_kubeconfig("kubeconfig has no client certificate"))?;
        let parsed = der::parse_certificate(leaf_der)?;

        let key_der = der::decode_pem_single_secret(&self.client_key_pem, "PRIVATE KEY")?;
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der, &rng)
            .map_err(|_err| {
                AuthError::invalid_kubeconfig("invalid client private key in kubeconfig")
            })?;
        if kp.public_key().as_ref() != parsed.subject_public_key.as_slice() {
            return Err(AuthError::invalid_kubeconfig(
                "kubeconfig client private key does not match client certificate public key",
            ));
        }

        Ok(identity)
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Section {
    Root,
    Clusters,
    Contexts,
    Users,
    Other,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum EntrySubBlock {
    /// Entry's top-level mapping keys (`name:`, `cluster:`/`context:`/`user:`, etc.).
    Entry,
    /// Direct fields inside the entry's payload mapping (`cluster:`, `context:`, or `user:`).
    Payload {
        header_indent: usize,
        child_indent: Option<usize>,
    },
    /// Ignored nested mapping/sequence (e.g. `extensions:`, `exec:`, `auth-provider:`).
    Ignored {
        key_indent: usize,
        return_to: IgnoredReturn,
    },
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum IgnoredReturn {
    Entry,
    Payload {
        header_indent: usize,
        child_indent: Option<usize>,
    },
}

#[derive(Default)]
struct ClusterEntry {
    name: Option<String>,
    server: Option<String>,
    ca_b64: Option<String>,
}

#[derive(Default)]
struct ContextEntry {
    name: Option<String>,
    cluster: Option<String>,
    user: Option<String>,
}

#[derive(Default)]
struct UserEntry {
    name: Option<String>,
    cert_b64: Option<String>,
    key_b64: Option<Zeroizing<String>>,
}

#[derive(Default)]
struct RawKubeconfigDoc {
    api_version: Option<String>,
    kind: Option<String>,
    current_context: Option<String>,
    clusters: Vec<ClusterEntry>,
    contexts: Vec<ContextEntry>,
    users: Vec<UserEntry>,
}

struct KubeconfigScanner {
    section: Section,
    item_indent: Option<usize>,
    entry_child_indent: Option<usize>,
    sub_block: EntrySubBlock,
    doc: RawKubeconfigDoc,
}

impl KubeconfigScanner {
    fn new() -> Self {
        Self {
            section: Section::Root,
            item_indent: None,
            entry_child_indent: None,
            sub_block: EntrySubBlock::Entry,
            doc: RawKubeconfigDoc::default(),
        }
    }

    fn scan_line(&mut self, raw_line: &str) -> AuthResult<()> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let is_list_item = trimmed == "-" || trimmed.starts_with("- ");
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            return Ok(());
        }

        if indent == 0 && !is_list_item && !raw_line.starts_with('\t') {
            return self.handle_root_line(trimmed);
        }
        if matches!(self.section, Section::Root | Section::Other) {
            return Ok(());
        }

        let Some((key_col, kv_line)) =
            self.advance_entry_state(raw_line, trimmed, indent, is_list_item)
        else {
            return Ok(());
        };
        self.apply_entry_kv(key_col, kv_line)
    }

    fn handle_root_line(&mut self, trimmed: &str) -> AuthResult<()> {
        self.item_indent = None;
        self.entry_child_indent = None;
        self.sub_block = EntrySubBlock::Entry;
        let Some((k, v)) = trimmed.split_once(':') else {
            self.section = Section::Other;
            return Ok(());
        };
        let key = k.trim();
        let val_trimmed = v.trim();
        match key {
            "clusters" => self.section = Section::Clusters,
            "contexts" => self.section = Section::Contexts,
            "users" => self.section = Section::Users,
            "apiVersion" | "kind" | "current-context" => {
                self.section = Section::Root;
                if !val_trimmed.is_empty() && !val_trimmed.starts_with('#') {
                    let val = unquote_yaml(val_trimmed)?;
                    if !val.is_empty() {
                        match key {
                            "apiVersion" => self.doc.api_version = Some(val),
                            "kind" => self.doc.kind = Some(val),
                            "current-context" => self.doc.current_context = Some(val),
                            _ => {}
                        }
                    }
                }
            }
            _ => self.section = Section::Other,
        }
        Ok(())
    }

    fn advance_entry_state<'a>(
        &mut self,
        raw_line: &str,
        trimmed: &'a str,
        indent: usize,
        is_list_item: bool,
    ) -> Option<(usize, &'a str)> {
        if is_list_item {
            let expected_indent = *self.item_indent.get_or_insert(indent);
            if indent != expected_indent {
                // Nested list item (e.g. under `extensions:` or `exec.args:`): never split
                // the enclosing cluster/context/user entry or overwrite its fields.
                return None;
            }
            match self.section {
                Section::Clusters => self.doc.clusters.push(ClusterEntry::default()),
                Section::Contexts => self.doc.contexts.push(ContextEntry::default()),
                Section::Users => self.doc.users.push(UserEntry::default()),
                Section::Root | Section::Other => {}
            }
            self.entry_child_indent = None;
            self.sub_block = EntrySubBlock::Entry;
            if trimmed == "-" {
                return None;
            }
            let after_dash = raw_line.get(indent.saturating_add(1)..).unwrap_or("");
            let spaces_after_dash = after_dash.bytes().take_while(|&b| b == b' ').count();
            let col = indent.saturating_add(1).saturating_add(spaces_after_dash);
            return Some((col, trimmed.strip_prefix("- ").unwrap_or("").trim_start()));
        }

        if let EntrySubBlock::Ignored {
            key_indent,
            return_to,
        } = self.sub_block
        {
            if indent > key_indent {
                return None;
            }
            self.sub_block = match return_to {
                IgnoredReturn::Payload {
                    header_indent,
                    child_indent,
                } => EntrySubBlock::Payload {
                    header_indent,
                    child_indent,
                },
                IgnoredReturn::Entry => EntrySubBlock::Entry,
            };
        }
        if let EntrySubBlock::Payload { header_indent, .. } = self.sub_block {
            if indent <= header_indent {
                self.sub_block = EntrySubBlock::Entry;
            }
        }
        Some((indent, trimmed))
    }

    fn apply_entry_kv(&mut self, key_col: usize, kv_line: &str) -> AuthResult<()> {
        let Some((k, v)) = kv_line.split_once(':') else {
            return Ok(());
        };
        // Restrict entry and payload fields strictly to direct children at the block's
        // first-seen child indent so anchored/nested blocks (e.g. `extensions: &extras`
        // followed by `- extension:\n    server: ...`) never overwrite enclosing fields.
        match &mut self.sub_block {
            EntrySubBlock::Entry => {
                let expected = *self.entry_child_indent.get_or_insert(key_col);
                if key_col > expected {
                    return Ok(());
                }
            }
            EntrySubBlock::Payload { child_indent, .. } => {
                let expected = *child_indent.get_or_insert(key_col);
                if key_col > expected {
                    return Ok(());
                }
            }
            EntrySubBlock::Ignored { .. } => return Ok(()),
        }
        let key = k.trim();
        let val_trimmed = v.trim();
        if val_trimmed.is_empty() || val_trimmed.starts_with('#') {
            self.enter_nested_block(key_col, key);
            return Ok(());
        }
        let val = unquote_yaml(val_trimmed)?;
        if !val.is_empty() {
            self.assign_entry_field(key, val);
        }
        Ok(())
    }

    fn enter_nested_block(&mut self, key_col: usize, key: &str) {
        match self.sub_block {
            EntrySubBlock::Entry => {
                let is_payload = matches!(
                    (self.section, key),
                    (Section::Clusters, "cluster")
                        | (Section::Contexts, "context")
                        | (Section::Users, "user")
                );
                self.sub_block = if is_payload {
                    EntrySubBlock::Payload {
                        header_indent: key_col,
                        child_indent: None,
                    }
                } else {
                    EntrySubBlock::Ignored {
                        key_indent: key_col,
                        return_to: IgnoredReturn::Entry,
                    }
                };
            }
            EntrySubBlock::Payload {
                header_indent,
                child_indent,
            } => {
                self.sub_block = EntrySubBlock::Ignored {
                    key_indent: key_col,
                    return_to: IgnoredReturn::Payload {
                        header_indent,
                        child_indent,
                    },
                };
            }
            EntrySubBlock::Ignored { .. } => {}
        }
    }

    fn assign_entry_field(&mut self, key: &str, val: String) {
        match (self.section, self.sub_block, key) {
            (Section::Clusters, EntrySubBlock::Entry, "name") => {
                if let Some(entry) = self.doc.clusters.last_mut() {
                    entry.name = Some(val);
                }
            }
            (Section::Clusters, EntrySubBlock::Payload { .. }, "server") => {
                if let Some(entry) = self.doc.clusters.last_mut() {
                    entry.server = Some(val);
                }
            }
            (Section::Clusters, EntrySubBlock::Payload { .. }, "certificate-authority-data") => {
                if let Some(entry) = self.doc.clusters.last_mut() {
                    entry.ca_b64 = Some(val);
                }
            }
            (Section::Contexts, EntrySubBlock::Entry, "name") => {
                if let Some(entry) = self.doc.contexts.last_mut() {
                    entry.name = Some(val);
                }
            }
            (Section::Contexts, EntrySubBlock::Payload { .. }, "cluster") => {
                if let Some(entry) = self.doc.contexts.last_mut() {
                    entry.cluster = Some(val);
                }
            }
            (Section::Contexts, EntrySubBlock::Payload { .. }, "user") => {
                if let Some(entry) = self.doc.contexts.last_mut() {
                    entry.user = Some(val);
                }
            }
            (Section::Users, EntrySubBlock::Entry, "name") => {
                if let Some(entry) = self.doc.users.last_mut() {
                    entry.name = Some(val);
                }
            }
            (Section::Users, EntrySubBlock::Payload { .. }, "client-certificate-data") => {
                if let Some(entry) = self.doc.users.last_mut() {
                    entry.cert_b64 = Some(val);
                }
            }
            (Section::Users, EntrySubBlock::Payload { .. }, "client-key-data") => {
                if let Some(entry) = self.doc.users.last_mut() {
                    entry.key_b64 = Some(Zeroizing::new(val));
                }
            }
            _ => {}
        }
    }
}

fn scan_kubeconfig_yaml(yaml: &str) -> AuthResult<RawKubeconfigDoc> {
    let mut scanner = KubeconfigScanner::new();
    for raw_line in yaml.lines() {
        scanner.scan_line(raw_line)?;
    }
    Ok(scanner.doc)
}

fn push_yaml_quoted(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn unquote_yaml(s: &str) -> AuthResult<String> {
    if let Some(after_open) = s.strip_prefix('"') {
        let Some(inner) = after_open.strip_suffix('"') else {
            return Err(AuthError::invalid_kubeconfig(
                "unterminated double-quoted YAML scalar",
            ));
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        return Err(AuthError::invalid_kubeconfig(format!(
                            "unsupported YAML escape \\{other}"
                        )));
                    }
                    None => {
                        return Err(AuthError::invalid_kubeconfig(
                            "trailing backslash in double-quoted YAML scalar",
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(after_open) = s.strip_prefix('\'') {
        let Some(inner) = after_open.strip_suffix('\'') else {
            return Err(AuthError::invalid_kubeconfig(
                "unterminated single-quoted YAML scalar",
            ));
        };
        return Ok(inner.replace("''", "'"));
    }
    Ok(s.to_owned())
}

fn decode_b64_utf8(b64: &str, field: &str) -> AuthResult<String> {
    let bytes = B64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|_err| AuthError::invalid_kubeconfig(format!("invalid base64 in {field}")))?;
    String::from_utf8(bytes)
        .map_err(|_err| AuthError::invalid_kubeconfig(format!("{field} is not valid UTF-8")))
}

fn validate_server_url(url: &str) -> AuthResult<()> {
    if !url.starts_with("https://")
        || url.len() <= "https://".len()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '"' | '\''))
    {
        return Err(AuthError::invalid_kubeconfig(format!(
            "invalid kubeconfig server URL {url:?}: must be a single-line https:// URL"
        )));
    }
    Ok(())
}

fn validate_yaml_scalar(label: &str, val: &str) -> AuthResult<()> {
    if val.is_empty()
        || val
            .chars()
            .any(|c| c.is_control() || matches!(c, '\n' | '\r'))
    {
        return Err(AuthError::invalid_kubeconfig(format!(
            "invalid kubeconfig {label} {val:?}"
        )));
    }
    Ok(())
}
