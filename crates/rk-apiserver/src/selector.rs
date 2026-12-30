//! Label and field selectors (`labels.Parse` / `fields.ParseSelector`).

use rk_cel::ShardSelector;
use rk_meta_soa::LabelSelector;

use crate::erased::{KindOps, kind_ops_of};
use crate::error::{ApiError, ApiResult};
use crate::kind::{ApiKind, field_value, label_lookup};
use crate::registry::{FieldLabelConversion, ResourceDef};

/// One `fields.Selector` term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldTerm {
    /// Field label (e.g. `spec.nodeName`).
    pub field: String,
    /// Expected value.
    pub value: String,
    /// `!=` instead of `=` / `==`.
    pub negate: bool,
}

/// Parsed `fieldSelector` (ANDed terms).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldSelector {
    /// Terms.
    pub terms: Vec<FieldTerm>,
}

/// Exact-value push-down summary for one field in a [`FieldSelector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExactField<'a> {
    /// No positive equality constraint on this field.
    Any,
    /// Every matching object must have this exact value for the field.
    Exact(&'a str),
    /// Conflicting terms make a match impossible (e.g. `a=x,a=y` or `a=x,a!=x`).
    Impossible,
}

impl FieldSelector {
    /// Parses `raw` exactly like upstream `fields.ParseSelector`
    /// (`staging/src/k8s.io/apimachinery/pkg/fields/selector.go:376-457`):
    /// terms split on unescaped `,` are sorted, empty terms are skipped, the
    /// field label is taken verbatim up to the first `!=` / `==` / `=` (no
    /// trimming, no escapes) and the value is unescaped (`\\`, `\,`, `\=`).
    pub fn parse(raw: &str) -> ApiResult<Self> {
        if raw.is_empty() {
            return Ok(Self { terms: Vec::new() });
        }
        let mut parts = split_terms(raw);
        parts.sort_unstable();
        let mut terms = Vec::with_capacity(parts.len());
        for part in parts {
            if part.is_empty() {
                continue;
            }
            let Some((field, negate, rhs)) = split_term(part) else {
                return Err(ApiError::bad_request(format!(
                    "invalid selector: '{raw}'; can't understand '{part}'"
                )));
            };
            terms.push(FieldTerm {
                field: field.to_owned(),
                value: unescape_value(rhs).map_err(ApiError::bad_request)?,
                negate,
            });
        }
        Ok(Self { terms })
    }

    /// Matches everything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Rejects labels `K` cannot select on (upstream `is not a known field selector`).
    pub fn check_supported<K: ApiKind>(&self) -> ApiResult<()> {
        self.check_supported_def(K::DEF)
    }

    pub(crate) fn check_supported_def(&self, def: &ResourceDef) -> ApiResult<()> {
        for t in &self.terms {
            if !def.supports_field(&t.field) {
                return Err(unknown_field_selector_def(def, &t.field));
            }
        }
        Ok(())
    }

    /// Rejects unsupported labels and applies kind-specific field-label
    /// conversions (`scheme.AddFieldLabelConversionFunc`, e.g. Pod `spec.host`
    /// -> `spec.nodeName`, `pkg/apis/core/v1/conversion.go:34-55`).
    pub fn convert_and_check<K: ApiKind>(&mut self) -> ApiResult<()> {
        self.convert_and_check_ops(kind_ops_of::<K>())
    }

    pub(crate) fn convert_and_check_ops(&mut self, ops: &KindOps) -> ApiResult<()> {
        for t in &mut self.terms {
            if !ops.def.supports_field(&t.field) {
                return Err(unknown_field_selector_def(ops.def, &t.field));
            }
            if let Some(converted) = (ops.convert_field_label)(&t.field) {
                t.field.clear();
                t.field.push_str(converted);
            }
        }
        Ok(())
    }

    /// Whether `obj` matches.
    pub fn matches<K: ApiKind>(&self, obj: &K) -> bool {
        self.terms.iter().all(|t| {
            let v = field_value(obj, &t.field);
            let eq = v.as_deref() == Some(t.value.as_str());
            eq != t.negate
        })
    }

    /// Type-erased equivalent of [`Self::matches`].
    #[must_use]
    pub(crate) fn matches_erased(&self, obj: &dyn crate::erased::DynApiObj) -> bool {
        self.terms.iter().all(|t| {
            let v = match t.field.as_str() {
                "metadata.name" => Some(std::borrow::Cow::Borrowed(obj.meta().name.as_str())),
                "metadata.namespace" => {
                    Some(std::borrow::Cow::Borrowed(obj.meta().namespace.as_str()))
                }
                label => obj.field(label),
            };
            let eq = v.as_deref() == Some(t.value.as_str());
            eq != t.negate
        })
    }

    /// True when every term selects only on `metadata.name` or
    /// `metadata.namespace`, so full spec/status decoding is unnecessary.
    #[must_use]
    pub(crate) fn is_metadata_only(&self) -> bool {
        self.terms
            .iter()
            .all(|t| matches!(t.field.as_str(), "metadata.name" | "metadata.namespace"))
    }

    /// Evaluates a metadata-only field selector directly against `ObjectMeta`.
    #[must_use]
    pub(crate) fn matches_meta(&self, meta: &rk_api_meta::ObjectMeta) -> bool {
        self.terms.iter().all(|t| {
            let v = match t.field.as_str() {
                "metadata.name" => Some(meta.name.as_str()),
                "metadata.namespace" => Some(meta.namespace.as_str()),
                _ => None,
            };
            let eq = v == Some(t.value.as_str());
            eq != t.negate
        })
    }

    /// Extracts an exact equality constraint for `field` if present.
    #[must_use]
    pub(crate) fn exact_value(&self, field: &str) -> ExactField<'_> {
        let mut exact: Option<&str> = None;
        for t in &self.terms {
            if t.field != field || t.negate {
                continue;
            }
            match exact {
                None => exact = Some(t.value.as_str()),
                Some(prev) if prev != t.value.as_str() => return ExactField::Impossible,
                Some(_) => {}
            }
        }
        let Some(v) = exact else {
            return ExactField::Any;
        };
        if self
            .terms
            .iter()
            .any(|t| t.field == field && t.negate && t.value.as_str() == v)
        {
            return ExactField::Impossible;
        }
        ExactField::Exact(v)
    }

    #[must_use]
    pub(crate) fn exact_name(&self) -> ExactField<'_> {
        self.exact_value("metadata.name")
    }

    #[must_use]
    pub(crate) fn exact_namespace(&self) -> ExactField<'_> {
        self.exact_value("metadata.namespace")
    }

    #[must_use]
    pub(crate) fn exact_node_name(&self) -> ExactField<'_> {
        self.exact_value("spec.nodeName")
    }
}

/// The `400` message of an unsupported field label: upstream
/// `Scheme.ConvertFieldLabel` (`staging/src/k8s.io/apimachinery/pkg/runtime/scheme.go:472-478`)
/// reports a registered conversion func's own error (`field label not
/// supported: X`, `pkg/apis/core/v1/conversion.go`,
/// `pkg/apis/events/v1/conversion.go`, `pkg/apis/certificates/v1/conversion.go`)
/// and otherwise `DefaultMetaV1FieldSelectorConversion`'s
/// (`staging/src/k8s.io/apimachinery/pkg/runtime/conversion.go:30-39`).
#[cold]
#[inline(never)]
fn unknown_field_selector_def(def: &ResourceDef, field: &str) -> ApiError {
    ApiError::bad_request(match def.field_label_conversion() {
        FieldLabelConversion::Custom { .. } => format!("field label not supported: {field}"),
        FieldLabelConversion::Default => format!(
            "{} is not a known field selector: only \"metadata.name\", \"metadata.namespace\"",
            rk_authz_eval::rule::go_quote(field)
        ),
    })
}

/// `fields.splitTerms`: splits on `,` not preceded by an unescaped `\`,
/// keeping escapes in the terms (`""` has no terms).
fn split_terms(raw: &str) -> Vec<&str> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut terms = Vec::new();
    let (mut start, mut in_slash) = (0, false);
    for (i, c) in raw.char_indices() {
        if in_slash {
            in_slash = false;
        } else if c == '\\' {
            in_slash = true;
        } else if c == ',' {
            terms.push(raw.get(start..i).unwrap_or_default());
            start = i + 1;
        }
    }
    terms.push(raw.get(start..).unwrap_or_default());
    terms
}

/// `fields.splitTerm`: `(field, negate, raw value)` split at the first
/// `!=` / `==` / `=` (checked in that order at each position).
fn split_term(term: &str) -> Option<(&str, bool, &str)> {
    for (i, _) in term.char_indices() {
        let (lhs, rest) = term.split_at(i);
        for (op, negate) in [("!=", true), ("==", false), ("=", false)] {
            if let Some(rhs) = rest.strip_prefix(op) {
                return Some((lhs, negate, rhs));
            }
        }
    }
    None
}

/// `fields.UnescapeValue`: `\\`, `\,` and `\=` are the only escapes, and
/// unescaped `,` / `=` are rejected (Go prints the rune as a number).
fn unescape_value(s: &str) -> Result<String, String> {
    if !s.contains(['\\', ',', '=']) {
        return Ok(s.to_owned());
    }
    let mut v = String::with_capacity(s.len());
    let mut in_slash = false;
    for c in s.chars() {
        if in_slash {
            if !matches!(c, '\\' | ',' | '=') {
                return Err(format!(
                    "invalid field selector: invalid escape sequence: \\{c}"
                ));
            }
            v.push(c);
            in_slash = false;
        } else if c == '\\' {
            in_slash = true;
        } else if matches!(c, ',' | '=') {
            return Err(format!(
                "invalid field selector: unescaped character in value: {}",
                u32::from(c)
            ));
        } else {
            v.push(c);
        }
    }
    if in_slash {
        return Err("invalid field selector: invalid escape sequence: \\".to_owned());
    }
    Ok(v)
}

/// Label, field and shard selectors of one list / watch.
#[derive(Clone, Debug, Default)]
pub struct Selectors {
    /// Parsed label selector (`None` = everything).
    pub labels: Option<LabelSelector>,
    /// Parsed field selector.
    pub fields: FieldSelector,
    /// Parsed `shardSelector` (`None` = everything).
    pub shard: Option<ShardSelector>,
}

/// Parses a `labelSelector` once:
///
/// * empty / Kubernetes-whitespace-only selectors (`' '`, `'\t'`, `'\r'`,
///   `'\n'`) return `Ok(None)` with zero heap allocations (`v1/conversion.go:226`);
/// * non-empty valid selectors are parsed once by [`LabelSelector::parse`];
/// * invalid selectors compute upstream's exact `labels.Parse` message on the
///   cold error path via [`rk_meta_soa::label_parse_error`].
pub(crate) fn parse_label_selector(label: &str) -> ApiResult<Option<LabelSelector>> {
    if label.is_empty()
        || label
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(None);
    }
    // Guard against non-ASCII / vertical-tab / form-feed whitespace that
    // `str::trim()` would swallow but upstream `labels.isWhitespace` rejects.
    if !label.is_ascii() || label.bytes().any(|b| matches!(b, 0x0b | 0x0c)) {
        if let Some(msg) = rk_meta_soa::label_parse_error(label) {
            return Err(ApiError::bad_request(msg));
        }
    }
    let sel = LabelSelector::parse(label).map_err(|e| label_parse_err_cold(label, &e))?;
    Ok((!sel.is_everything()).then_some(sel))
}

#[cold]
#[inline(never)]
fn label_parse_err_cold(label: &str, err: &rk_meta_soa::SelectorParseError) -> ApiError {
    ApiError::bad_request(
        rk_meta_soa::label_parse_error(label)
            .unwrap_or_else(|| format!("unable to parse requirement: {}", err.0)),
    )
}

impl Selectors {
    /// Parses both selectors for kind `K`.
    pub fn parse<K: ApiKind>(label: &str, field: &str) -> ApiResult<Self> {
        Self::parse_ops(kind_ops_of::<K>(), label, field)
    }

    pub(crate) fn parse_ops(ops: &KindOps, label: &str, field: &str) -> ApiResult<Self> {
        let labels = parse_label_selector(label)?;
        let mut fields = FieldSelector::parse(field)?;
        fields.convert_and_check_ops(ops)?;
        Ok(Self {
            labels,
            fields,
            shard: None,
        })
    }

    /// Adds the raw `shardSelector` query value (`""` = none).
    pub(crate) fn with_shard(mut self, raw: &str) -> ApiResult<Self> {
        self.shard = crate::sharding::parse(raw)?;
        Ok(self)
    }

    /// Every selector of a watch (type-erased over [`KindOps`]).
    pub(crate) fn of_watch_ops(ops: &KindOps, p: &crate::watch::WatchParams) -> ApiResult<Self> {
        Self::parse_ops(ops, &p.label_selector, &p.field_selector)?.with_shard(&p.shard_selector)
    }

    /// Selects everything.
    #[must_use]
    pub fn is_everything(&self) -> bool {
        self.labels.is_none() && self.fields.is_empty() && self.shard.is_none()
    }

    /// Whether `obj` matches every selector.
    pub fn matches<K: ApiKind>(&self, obj: &K) -> bool {
        self.labels
            .as_ref()
            .is_none_or(|l| l.matches_with(label_lookup(obj.meta())))
            && self.fields.matches(obj)
            && crate::sharding::matches_meta(self.shard.as_ref(), obj.meta())
    }

    /// Type-erased equivalent of [`Self::matches`].
    #[must_use]
    pub(crate) fn matches_erased(&self, obj: &dyn crate::erased::DynApiObj) -> bool {
        self.labels
            .as_ref()
            .is_none_or(|l| l.matches_with(label_lookup(obj.meta())))
            && self.fields.matches_erased(obj)
            && crate::sharding::matches_meta(self.shard.as_ref(), obj.meta())
    }

    /// Evaluates label, shard and metadata-only field selectors against
    /// `ObjectMeta`.
    #[must_use]
    pub(crate) fn matches_meta(&self, meta: &rk_api_meta::ObjectMeta) -> bool {
        self.labels
            .as_ref()
            .is_none_or(|l| l.matches_with(label_lookup(meta)))
            && self.fields.matches_meta(meta)
            && crate::sharding::matches_meta(self.shard.as_ref(), meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apps::ReplicaSet;
    use rk_api_core::{ConfigMap, Namespace, Node, PersistentVolume, Pod};
    use rk_api_rbac::ClusterRole;

    #[test]
    fn field_selector_terms() {
        let s = FieldSelector::parse("spec.nodeName=n1,status.phase!=Failed").unwrap();
        assert_eq!(s.terms.len(), 2);
        assert!(s.terms[1].negate);
        let s = FieldSelector::parse(r"metadata.name==a\,b").unwrap();
        assert_eq!(s.terms[0].value, "a,b");
        assert!(FieldSelector::parse("nonsense").is_err());
        assert!(FieldSelector::parse("").unwrap().is_empty());
    }

    #[test]
    fn selectors_match_pods() {
        let mut p = Pod::default();
        p.metadata.name = "a".into();
        p.metadata.labels = Some([("tier".to_owned(), "be".to_owned())].into());
        p.spec.node_name = "n1".into();
        let s = Selectors::parse::<Pod>("tier in (be),!legacy", "spec.nodeName=n1").unwrap();
        assert!(s.matches(&p));
        let s = Selectors::parse::<Pod>("tier=fe", "").unwrap();
        assert!(!s.matches(&p));
        assert!(Selectors::parse::<Pod>("", "spec.bogus=x").is_err());
        let s = Selectors::parse::<Pod>("", "metadata.name!=a").unwrap();
        assert!(!s.matches(&p));
    }

    #[test]
    fn unknown_field_selector_matches_upstream_message() {
        let msg = |r: ApiResult<Selectors>| {
            let e = r.unwrap_err();
            assert_eq!((e.code(), e.reason()), (400, "BadRequest"));
            e.message().to_owned()
        };
        // `DefaultMetaV1FieldSelectorConversion` kinds.
        assert_eq!(
            msg(Selectors::parse::<ConfigMap>("", "data.a=1")),
            "\"data.a\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );
        assert_eq!(
            msg(Selectors::parse::<PersistentVolume>("", "name=x")),
            "\"name\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );
        // LS7: apps/v1 ReplicaSet has no conversion func of its own.
        assert_eq!(
            msg(Selectors::parse::<ReplicaSet>("", "status.replicas=0")),
            "\"status.replicas\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );
        // Kind-specific conversion funcs.
        assert_eq!(
            msg(Selectors::parse::<Pod>("", "spec.bogus=x")),
            "field label not supported: spec.bogus"
        );
        assert_eq!(
            msg(Selectors::parse::<Node>("", "spec.bogus=x")),
            "field label not supported: spec.bogus"
        );
        // LS7: Namespace / Node conversion funcs reject `metadata.namespace`.
        assert_eq!(
            msg(Selectors::parse::<Namespace>("", "metadata.namespace=")),
            "field label not supported: metadata.namespace"
        );
        assert_eq!(
            msg(Selectors::parse::<Node>("", "metadata.namespace=")),
            "field label not supported: metadata.namespace"
        );
        // LS7: the field label is not trimmed.
        assert_eq!(
            msg(Selectors::parse::<ConfigMap>("", " metadata.name=cm1")),
            "\" metadata.name\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );
        assert_eq!(
            msg(Selectors::parse::<Pod>(
                "",
                "metadata.name=n1, metadata.namespace=ls-g"
            )),
            "field label not supported:  metadata.namespace"
        );
        // Terms are checked in sorted order, like upstream's sorted `andTerm`.
        assert_eq!(
            msg(Selectors::parse::<Pod>("", "zz=1,aa=2")),
            "field label not supported: aa"
        );
        assert!(Selectors::parse::<Namespace>("", "metadata.name=a,status.phase=Active").is_ok());
        assert!(Selectors::parse::<ClusterRole>("", "metadata.namespace=x").is_ok());
    }

    /// Messages of upstream `fields.ParseSelector` (apimachinery v0.37.3).
    #[test]
    fn field_selector_parse_matches_upstream() {
        let err = |raw: &str| FieldSelector::parse(raw).unwrap_err().message().to_owned();
        assert_eq!(
            err("nonsense"),
            "invalid selector: 'nonsense'; can't understand 'nonsense'"
        );
        assert_eq!(
            err("b=1,nonsense,a=2"),
            "invalid selector: 'b=1,nonsense,a=2'; can't understand 'nonsense'"
        );
        assert_eq!(
            err("a=1, "),
            "invalid selector: 'a=1, '; can't understand ' '"
        );
        assert_eq!(err(" "), "invalid selector: ' '; can't understand ' '");
        assert_eq!(
            err("a=b=c"),
            "invalid field selector: unescaped character in value: 61"
        );
        assert_eq!(
            err(r"a\=b=c"),
            "invalid field selector: unescaped character in value: 61"
        );
        assert_eq!(
            err(r"a=b\c"),
            r"invalid field selector: invalid escape sequence: \c"
        );
        assert_eq!(
            err(r"a=b\"),
            r"invalid field selector: invalid escape sequence: \"
        );
        let ok = FieldSelector::parse("a=b!c").unwrap();
        assert_eq!(
            (ok.terms[0].field.as_str(), ok.terms[0].value.as_str()),
            ("a", "b!c")
        );
        assert!(FieldSelector::parse(",").unwrap().is_empty());
        let s = FieldSelector::parse(r"x!=1,a==2,m=\,\=\\").unwrap();
        let got: Vec<_> = s
            .terms
            .iter()
            .map(|t| (t.field.as_str(), t.value.as_str(), t.negate))
            .collect();
        assert_eq!(
            got,
            [("a", "2", false), ("m", r",=\", false), ("x", "1", true)]
        );
    }

    #[test]
    fn pod_field_selector_spec_host_and_pod_ips() {
        let mut p1 = Pod::default();
        p1.metadata.name = "p1".into();
        p1.spec.node_name = "node-x".into();
        p1.status.pod_ips = vec![rk_api_core::PodIP {
            ip: "10.0.0.1".into(),
        }];

        let mut p2 = Pod::default();
        p2.metadata.name = "p2".into();

        // Legacy `spec.host` alias converts to `spec.nodeName` and matches identically.
        let sel_host = Selectors::parse::<Pod>("", "spec.host=node-x").unwrap();
        assert_eq!(sel_host.fields.terms[0].field, "spec.nodeName");
        assert!(sel_host.matches(&p1));
        assert!(!sel_host.matches(&p2));

        let sel_empty_host = Selectors::parse::<Pod>("", "spec.host=").unwrap();
        assert!(!sel_empty_host.matches(&p1));
        assert!(sel_empty_host.matches(&p2));

        // `status.podIP` falls back to `status.podIPs[0].ip` (upstream ToSelectableFields).
        let sel_ip = Selectors::parse::<Pod>("", "status.podIP=10.0.0.1").unwrap();
        assert!(sel_ip.matches(&p1));
        assert!(!sel_ip.matches(&p2));

        // `status.podIPs` is accepted and unset in ToSelectableFields (`""` only).
        let sel_ips_empty = Selectors::parse::<Pod>("", "status.podIPs=").unwrap();
        assert!(sel_ips_empty.matches(&p1));
        assert!(sel_ips_empty.matches(&p2));

        let sel_ips_val = Selectors::parse::<Pod>("", "status.podIPs=10.0.0.1").unwrap();
        assert!(!sel_ips_val.matches(&p1));
        assert!(!sel_ips_val.matches(&p2));

        let sel_ips_ne = Selectors::parse::<Pod>("", "status.podIPs!=10.0.0.1").unwrap();
        assert!(sel_ips_ne.matches(&p1));
        assert!(sel_ips_ne.matches(&p2));
    }

    /// LS8: label selector errors carry upstream `labels.Parse`'s text.
    #[test]
    fn label_selector_errors_match_upstream() {
        let e = Selectors::parse::<Pod>("env in prod", "").unwrap_err();
        assert_eq!((e.code(), e.reason()), (400, "BadRequest"));
        assert_eq!(
            e.message(),
            "unable to parse requirement: found 'prod' expected: '('"
        );
        let e = Selectors::parse::<Pod>("env=prod,", "").unwrap_err();
        assert_eq!(e.message(), "found '', expected: identifier after ','");
    }
}
