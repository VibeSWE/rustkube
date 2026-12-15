//! MIGRATE-METRICS-APISERVICE: the migration import's record of every
//! imported `insecureSkipTLSVerify: true` `APIService`, and the aggregator's
//! use of it.
//!
//! The aggregator refuses `insecureSkipTLSVerify: true` while
//! [`super::AggregationConfig::allow_insecure_skip_tls_verify`] is `false`
//! (the `rustkube-server-single` default): the front-proxy client
//! certificate is never presented over unverified TLS. A cluster migrated
//! from K3s or upstream brings registrations that rely on it: upstream's own
//! metrics-server manifest (`cluster/addons/metrics-server/metrics-apiservice.yaml`)
//! sets `insecureSkipTLSVerify: true` without a `caBundle`.
//!
//! `rustkube migrate import-snapshot` therefore writes one record per such
//! imported `APIService`, in the same import transaction, under
//! [`IMPORTED_INSECURE_PREFIX`]: its name and `metadata.uid`. The aggregator
//! dials exactly those `APIService`s with upstream semantics (unverified
//! TLS, front-proxy client certificate presented) while the stored object
//! still has that name, that uid and `insecureSkipTLSVerify: true`
//! ([`ImportedInsecure::permits`]). Everything else keeps the server policy:
//! an `APIService` created after the import, or deleted and re-created
//! (a new uid), is refused as before.
//!
//! The record cannot be granted through the API. It lives in RustKube's
//! server-private key space (`/registry/rustkube.internal/`), which no
//! built-in resource and no custom resource is stored under (pinned by a
//! test here), so no REST path reads, lists or writes it. It is not an
//! annotation or label: nothing a client can set on the `APIService`
//! changes the decision. Only an offline import into the data directory
//! writes it.
//!
//! The remedy is always the same and is logged with every grant: give the
//! `APIService` a `spec.caBundle` (and drop `insecureSkipTLSVerify`).

use std::collections::BTreeMap;

use rk_api_apiregistration::APIService;
use serde_json::{Map, Value};

/// Key prefix of the import records (`<prefix><APIService name>`).
pub const IMPORTED_INSECURE_PREFIX: &str =
    "/registry/rustkube.internal/imported-insecure-apiservices/";

/// Format tag of a record value.
pub const RECORD_FORMAT: &str = "rustkube.io/imported-insecure-apiservice/v1";

/// What an operator does to stop relying on the record.
pub const REMEDY: &str = "give the APIService a spec.caBundle that signs its serving certificate \
                          and drop insecureSkipTLSVerify";

/// `true` for an `APIService` the import records: a remote one
/// (`spec.service`) with `insecureSkipTLSVerify: true` and a uid.
#[must_use]
pub fn qualifies(a: &APIService) -> bool {
    a.spec.service.is_some() && a.spec.insecure_skip_tls_verify && !a.metadata.uid.is_empty()
}

/// The import record of one `APIService`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedInsecureApiService {
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid` at import.
    pub uid: String,
}

impl ImportedInsecureApiService {
    /// The record of `a` (callers check [`qualifies`] first).
    #[must_use]
    pub fn new(a: &APIService) -> Self {
        Self {
            name: a.metadata.name.clone(),
            uid: a.metadata.uid.clone(),
        }
    }

    /// The record's storage key.
    #[must_use]
    pub fn key(&self) -> Vec<u8> {
        format!("{IMPORTED_INSECURE_PREFIX}{}", self.name).into_bytes()
    }

    /// The record's stored value (JSON).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut o = Map::new();
        o.insert("format".to_owned(), Value::from(RECORD_FORMAT));
        o.insert("name".to_owned(), Value::from(self.name.as_str()));
        o.insert("uid".to_owned(), Value::from(self.uid.as_str()));
        Value::Object(o).to_string().into_bytes()
    }

    /// Parses the record stored under `key`.
    ///
    /// # Errors
    /// Why the record is unusable (it then grants nothing).
    pub fn parse(key: &[u8], raw: &[u8]) -> Result<Self, String> {
        let name = key
            .strip_prefix(IMPORTED_INSECURE_PREFIX.as_bytes())
            .and_then(|n| core::str::from_utf8(n).ok())
            .filter(|n| !n.is_empty() && !n.contains('/'))
            .ok_or_else(|| "malformed imported-insecure APIService record key".to_owned())?;
        let v: Value = serde_json::from_slice(raw)
            .map_err(|e| format!("imported-insecure record of `{name}`: {e}"))?;
        let field = |f: &str| {
            v.get(f)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("imported-insecure record of `{name}` has no string `{f}`"))
        };
        let format = field("format")?;
        if format != RECORD_FORMAT {
            return Err(format!(
                "imported-insecure record of `{name}` has format {format:?}, not {RECORD_FORMAT:?}"
            ));
        }
        if field("name")? != name {
            return Err(format!(
                "imported-insecure record under `{name}` names `{}`",
                field("name")?
            ));
        }
        let uid = field("uid")?;
        if uid.is_empty() {
            return Err(format!(
                "imported-insecure record of `{name}` has an empty uid"
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            uid: uid.to_owned(),
        })
    }
}

/// The parsed records: `APIService` name → uid at import.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedInsecure {
    by_name: BTreeMap<String, String>,
    /// Records that failed to parse (`key: why`), granting nothing.
    pub invalid: Vec<String>,
}

impl ImportedInsecure {
    /// Parses every `(key, value)` read under [`IMPORTED_INSECURE_PREFIX`].
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Self {
        let mut out = Self::default();
        for (k, v) in entries {
            match ImportedInsecureApiService::parse(k, v) {
                Ok(r) => {
                    out.by_name.insert(r.name, r.uid);
                }
                Err(e) => out.invalid.push(e),
            }
        }
        out
    }

    /// Whether `a` is dialed with upstream `insecureSkipTLSVerify` semantics
    /// although the server policy refuses it: a record names it with its
    /// current uid, and it still asks for `insecureSkipTLSVerify`.
    #[must_use]
    pub fn permits(&self, a: &APIService) -> bool {
        qualifies(a)
            && self
                .by_name
                .get(&a.metadata.name)
                .is_some_and(|uid| *uid == a.metadata.uid)
    }

    /// Number of valid records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// `true` when no valid record exists.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apiregistration::ServiceReference;

    fn insecure(name: &str, uid: &str) -> APIService {
        let mut a = APIService::default();
        name.clone_into(&mut a.metadata.name);
        uid.clone_into(&mut a.metadata.uid);
        a.spec.group = "metrics.k8s.io".to_owned();
        a.spec.version = "v1beta1".to_owned();
        a.spec.insecure_skip_tls_verify = true;
        a.spec.service = Some(Box::new(ServiceReference {
            namespace: "kube-system".to_owned(),
            name: "metrics-server".to_owned(),
            port: Some(443),
        }));
        a
    }

    #[test]
    fn record_round_trips_and_permits_only_its_name_and_uid() {
        let a = insecure("v1beta1.metrics.k8s.io", "u-1");
        assert!(qualifies(&a));
        let rec = ImportedInsecureApiService::new(&a);
        let key = rec.key();
        assert_eq!(
            key,
            b"/registry/rustkube.internal/imported-insecure-apiservices/v1beta1.metrics.k8s.io"
        );
        let value = rec.to_json();
        assert_eq!(ImportedInsecureApiService::parse(&key, &value), Ok(rec));
        let set = ImportedInsecure::from_entries([(key.as_slice(), value.as_slice())]);
        assert_eq!((set.len(), set.invalid.len()), (1, 0));
        assert!(set.permits(&a));
        // Re-created (new uid): refused.
        assert!(!set.permits(&insecure("v1beta1.metrics.k8s.io", "u-2")));
        // Another name: refused.
        assert!(!set.permits(&insecure("v1beta1.other.example.com", "u-1")));
        // No longer insecure: the record is irrelevant (verified TLS).
        let mut verified = a.clone();
        verified.spec.insecure_skip_tls_verify = false;
        assert!(!set.permits(&verified));
        // Local (no service): never.
        let mut local = a;
        local.spec.service = None;
        assert!(!set.permits(&local));
    }

    #[test]
    fn malformed_records_grant_nothing() {
        let a = insecure("v1beta1.metrics.k8s.io", "u-1");
        let key = ImportedInsecureApiService::new(&a).key();
        let cases: [(&[u8], &[u8]); 6] = [
            (&key, b"not json"),
            (&key, br#"{"format":"other/v1","name":"v1beta1.metrics.k8s.io","uid":"u-1"}"#),
            (
                &key,
                br#"{"format":"rustkube.io/imported-insecure-apiservice/v1","name":"x","uid":"u-1"}"#,
            ),
            (
                &key,
                br#"{"format":"rustkube.io/imported-insecure-apiservice/v1","name":"v1beta1.metrics.k8s.io","uid":""}"#,
            ),
            (
                b"/registry/rustkube.internal/imported-insecure-apiservices/",
                br#"{"format":"rustkube.io/imported-insecure-apiservice/v1","name":"","uid":"u-1"}"#,
            ),
            (
                b"/registry/rustkube.internal/imported-insecure-apiservices/a/b",
                br#"{"format":"rustkube.io/imported-insecure-apiservice/v1","name":"a/b","uid":"u-1"}"#,
            ),
        ];
        let set = ImportedInsecure::from_entries(cases);
        assert!(set.is_empty());
        assert_eq!(set.invalid.len(), 6, "{:?}", set.invalid);
        assert!(!set.permits(&a));
    }

    /// No REST path reaches the record: no built-in resource and no custom
    /// resource is stored under (or above) the server-private prefix.
    #[test]
    fn record_prefix_is_not_served() {
        for def in crate::registry::ALL {
            let p = def.prefix;
            assert!(
                !IMPORTED_INSECURE_PREFIX.starts_with(p)
                    && !p.starts_with(IMPORTED_INSECURE_PREFIX),
                "resource {} (prefix {p}) overlaps {IMPORTED_INSECURE_PREFIX}",
                def.resource
            );
            if let Some(legacy) = def.legacy_collection_prefix("") {
                assert!(!IMPORTED_INSECURE_PREFIX.starts_with(legacy.as_str()));
            }
        }
        let cr = rk_crd::CR_STORAGE_ROOT;
        assert!(
            !IMPORTED_INSECURE_PREFIX.starts_with(cr) && !cr.starts_with(IMPORTED_INSECURE_PREFIX)
        );
    }
}
