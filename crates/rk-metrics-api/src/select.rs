//! `labelSelector` / `fieldSelector` semantics of metrics-server lists, and
//! label enrichment from the node / pod objects (the "inventory").
//!
//! metrics-server lists the pods / nodes its listers know (filtered by the
//! label selector on *their* labels), filters them by the field selector
//! over `metadata.name` / `metadata.namespace`
//! (`generic.ObjectMetaFieldsSet`), and reports the ones it has metrics for,
//! copying their labels. Other field labels are refused upstream by the
//! default field-label conversion (`400 "x" is not a known field selector`).

use std::collections::BTreeMap;

use rk_meta_soa::LabelSelector;

use crate::error::{ErrorKind, Result, err_cold};
use crate::store::{NodeUsage, PodUsage};

/// One node or pod known to the API (its labels feed `labelSelector`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Namespace (`""` for nodes).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
}

/// One `fieldSelector` term.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FieldTerm {
    namespace: bool,
    value: String,
    negate: bool,
}

/// Parsed `labelSelector` + `fieldSelector`.
#[derive(Clone, Debug, Default)]
pub struct Selector {
    labels: Option<LabelSelector>,
    fields: Vec<FieldTerm>,
}

impl Selector {
    /// Selects everything.
    #[must_use]
    pub fn everything() -> Self {
        Self::default()
    }

    /// Parses both selectors.
    ///
    /// # Errors
    /// [`ErrorKind::BadRequest`] with upstream's messages.
    pub fn parse(label_selector: &str, field_selector: &str) -> Result<Self> {
        let labels = if label_selector.trim().is_empty() {
            None
        } else {
            let sel = LabelSelector::parse(label_selector).map_err(|e| {
                err_cold(
                    ErrorKind::BadRequest,
                    format!("unable to parse requirement: {e}"),
                )
            })?;
            (!sel.is_everything()).then_some(sel)
        };
        let mut fields = Vec::new();
        for part in split_unescaped(field_selector) {
            if part.trim().is_empty() {
                continue;
            }
            fields.push(parse_term(&part)?);
        }
        Ok(Self { labels, fields })
    }

    /// Whether an object matches.
    #[must_use]
    pub fn matches(&self, namespace: &str, name: &str, labels: &BTreeMap<String, String>) -> bool {
        let labels_ok = self
            .labels
            .as_ref()
            .is_none_or(|l| l.matches_with(|k| labels.get(k).map(String::as_str)));
        labels_ok
            && self.fields.iter().all(|t| {
                let v = if t.namespace { namespace } else { name };
                (v == t.value) != t.negate
            })
    }
}

/// Splits on `,` not preceded by a `\`.
fn split_unescaped(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut esc = false;
    for c in raw.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == ',' {
            out.push(core::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if esc {
        cur.push('\\');
    }
    out.push(cur);
    out
}

/// `fields.UnescapeValue`.
fn unescape(v: &str) -> Result<String> {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            if matches!(c, ',' | '=') {
                return Err(bad_field(format!("invalid field selector value: {v}")));
            }
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(e @ ('\\' | ',' | '=')) => out.push(e),
            _ => return Err(bad_field(format!("invalid field selector value: {v}"))),
        }
    }
    Ok(out)
}

fn parse_term(part: &str) -> Result<FieldTerm> {
    let (field, value, negate) = if let Some((f, v)) = part.split_once("!=") {
        (f, v, true)
    } else if let Some((f, v)) = part.split_once("==") {
        (f, v, false)
    } else if let Some((f, v)) = part.split_once('=') {
        (f, v, false)
    } else {
        return Err(bad_field(format!(
            "invalid selector: '{part}'; can't understand '{part}'"
        )));
    };
    let namespace = match field.trim() {
        "metadata.name" => false,
        "metadata.namespace" => true,
        other => {
            return Err(bad_field(format!(
                "\"{other}\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
            )));
        }
    };
    Ok(FieldTerm {
        namespace,
        value: unescape(value)?,
        negate,
    })
}

#[cold]
#[inline(never)]
fn bad_field(msg: String) -> crate::Error {
    err_cold(ErrorKind::BadRequest, msg)
}

/// A usage enriched with its object's labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labeled<T> {
    /// The usage.
    pub item: T,
    /// The object's labels.
    pub labels: BTreeMap<String, String>,
}

/// The node usages to report: with an `inventory`, only nodes it contains
/// that match `sel` (labels copied from the object); without one, every
/// usage matching `sel` with no labels. Sorted by name.
#[must_use]
pub fn select_nodes(
    usages: Vec<NodeUsage>,
    inventory: Option<&[ObjectInfo]>,
    sel: &Selector,
) -> Vec<Labeled<NodeUsage>> {
    let none = BTreeMap::new();
    let Some(inv) = inventory else {
        return usages
            .into_iter()
            .filter(|u| sel.matches("", &u.name, &none))
            .map(|item| Labeled {
                item,
                labels: BTreeMap::new(),
            })
            .collect();
    };
    let mut by_name: BTreeMap<String, NodeUsage> =
        usages.into_iter().map(|u| (u.name.clone(), u)).collect();
    let mut out: Vec<Labeled<NodeUsage>> = inv
        .iter()
        .filter(|o| sel.matches("", &o.name, &o.labels))
        .filter_map(|o| {
            Some(Labeled {
                item: by_name.remove(&o.name)?,
                labels: o.labels.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.item.name.cmp(&b.item.name));
    out
}

/// [`select_nodes`] for pods (`inventory` objects are keyed by
/// `(namespace, name)`). Sorted by `(namespace, name)`.
#[must_use]
pub fn select_pods(
    usages: Vec<PodUsage>,
    inventory: Option<&[ObjectInfo]>,
    sel: &Selector,
) -> Vec<Labeled<PodUsage>> {
    let none = BTreeMap::new();
    let Some(inv) = inventory else {
        return usages
            .into_iter()
            .filter(|u| sel.matches(&u.namespace, &u.name, &none))
            .map(|item| Labeled {
                item,
                labels: BTreeMap::new(),
            })
            .collect();
    };
    // The namespace / name move into the key and back out of it, and every
    // lookup reuses one probe key: no per-pod string copies.
    let mut by_key: BTreeMap<(String, String), PodUsage> = usages
        .into_iter()
        .map(|mut u| {
            let key = (
                core::mem::take(&mut u.namespace),
                core::mem::take(&mut u.name),
            );
            (key, u)
        })
        .collect();
    let mut probe = (String::new(), String::new());
    let mut out: Vec<Labeled<PodUsage>> = inv
        .iter()
        .filter(|o| sel.matches(&o.namespace, &o.name, &o.labels))
        .filter_map(|o| {
            probe.0.clear();
            probe.0.push_str(&o.namespace);
            probe.1.clear();
            probe.1.push_str(&o.name);
            let ((namespace, name), item) = by_key.remove_entry(&probe)?;
            Some(Labeled {
                item: PodUsage {
                    namespace,
                    name,
                    ..item
                },
                labels: o.labels.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.item.namespace, &a.item.name).cmp(&(&b.item.namespace, &b.item.name)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn selectors() {
        let l = labels(&[("app", "web"), ("tier", "fe")]);
        let s = Selector::parse("app=web,tier in (fe,be)", "metadata.name=a").unwrap();
        assert!(s.matches("ns", "a", &l));
        assert!(!s.matches("ns", "b", &l));
        let s = Selector::parse("", "metadata.namespace!=kube-system").unwrap();
        assert!(s.matches("default", "x", &l));
        assert!(!s.matches("kube-system", "x", &l));
        let s = Selector::parse("app!=web", "").unwrap();
        assert!(!s.matches("ns", "a", &l));
        let s = Selector::parse("", r"metadata.name==a\,b").unwrap();
        assert!(s.matches("", "a,b", &l));
        // Nodes have no namespace: `metadata.namespace=` matches them.
        assert!(
            Selector::parse("", "metadata.namespace=")
                .unwrap()
                .matches("", "n1", &l)
        );
        let e = Selector::parse("", "spec.nodeName=n1").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadRequest);
        assert_eq!(
            e.message(),
            "\"spec.nodeName\" is not a known field selector: only \"metadata.name\", \"metadata.namespace\""
        );
        assert!(Selector::parse("", "nonsense").is_err());
        assert!(Selector::parse("a in (", "").is_err());
    }

    fn pod(ns: &str, name: &str, timestamp_ns: u64) -> PodUsage {
        PodUsage {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            timestamp_ns,
            window_ns: 1,
            containers: Vec::new(),
        }
    }

    fn object(ns: &str, name: &str, kv: &[(&str, &str)]) -> ObjectInfo {
        ObjectInfo {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            labels: labels(kv),
        }
    }

    /// Usages are matched to inventory objects by `(namespace, name)`:
    /// both come back intact, a later duplicate usage wins, an object
    /// listed twice takes its usage once, unknown objects are skipped, and
    /// the result is sorted by `(namespace, name)`.
    #[test]
    fn select_pods_matches_by_key() {
        let usages = vec![
            pod("b", "x", 1),
            pod("a", "y", 2),
            pod("b", "x", 3),
            pod("c", "z", 4),
        ];
        let inv = [
            object("b", "x", &[("k", "v")]),
            object("a", "y", &[]),
            object("b", "x", &[]),
            object("a", "missing", &[]),
        ];
        let got = select_pods(usages, Some(&inv[..]), &Selector::everything());
        let seen: Vec<_> = got
            .iter()
            .map(|p| {
                (
                    p.item.namespace.as_str(),
                    p.item.name.as_str(),
                    p.item.timestamp_ns,
                    p.labels.len(),
                )
            })
            .collect();
        assert_eq!(seen, [("a", "y", 2, 0), ("b", "x", 3, 1)]);
    }
}
