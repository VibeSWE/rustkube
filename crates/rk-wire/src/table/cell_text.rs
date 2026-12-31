//! Stack-backed formatting for table cells and grouped lists.
use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{Row, Subject};

/// Common table values fit in 64 bytes. Promote longer values to a String
/// once, preserving complete UTF-8 fragments and the regular JSON encoder.
struct CellText {
    bytes: [u8; 64],
    len: usize,
    overflow: String,
    started: bool,
}

impl CellText {
    fn new() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
            overflow: String::new(),
            started: false,
        }
    }

    fn with_capacity(size: usize) -> Self {
        let mut value = Self::new();
        if size > value.bytes.len() {
            value.overflow = String::with_capacity(size);
        }
        value
    }

    fn append(&mut self, text: &str) {
        self.started = true;
        if self.overflow.capacity() == 0 {
            if let Some(dst) = self.bytes.get_mut(self.len..self.len + text.len()) {
                dst.copy_from_slice(text.as_bytes());
                self.len += text.len();
                return;
            }
            let mut overflow = String::with_capacity((self.len + text.len()).max(128));
            overflow.push_str(self.inline());
            self.overflow = overflow;
        }
        self.overflow.push_str(text);
    }

    fn inline(&self) -> &str {
        std::str::from_utf8(self.bytes.split_at(self.len).0).unwrap_or_default()
    }

    fn as_str(&self) -> &str {
        if self.overflow.capacity() == 0 {
            self.inline()
        } else {
            &self.overflow
        }
    }
}

impl std::fmt::Write for CellText {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.append(text);
        Ok(())
    }
}

const _: () = assert!(core::mem::size_of::<CellText>() <= 104);

impl Row {
    /// Format short cells directly into stack storage. Keep the regular
    /// JSON string encoder for escaping and fall back for long user text.
    pub fn push_formatted(&mut self, args: std::fmt::Arguments<'_>) {
        let mut value = CellText::new();
        if value.write_fmt(args).is_ok() {
            self.push_str(value.as_str());
        } else {
            self.push_str(&args.to_string());
        }
    }

    /// Append the name and image columns from Kubernetes layoutContainerCells.
    pub fn push_containers(&mut self, containers: &[super::Container]) {
        match containers {
            [] => {
                self.push_str("");
                self.push_str("");
            }
            [c] => {
                self.push_str(&c.name);
                self.push_str(&c.image);
            }
            many => {
                let seps = many.len() - 1;
                let mut names = CellText::with_capacity(
                    seps + many.iter().map(|c| c.name.len()).sum::<usize>(),
                );
                let mut images = CellText::with_capacity(
                    seps + many.iter().map(|c| c.image.len()).sum::<usize>(),
                );
                for (i, c) in many.iter().enumerate() {
                    if i != 0 {
                        names.append(",");
                        images.append(",");
                    }
                    names.append(&c.name);
                    images.append(&c.image);
                }
                self.push_str(names.as_str());
                self.push_str(images.as_str());
            }
        }
    }

    /// Append a metav1.FormatLabelSelector cell, including its placeholders.
    pub fn push_label_selector(&mut self, selector: Option<&super::LabelSelector>) {
        match selector {
            None => self.push_str("<none>"),
            Some(sel) if !sel.match_expressions.is_empty() => {
                self.push_str(&super::format_label_selector(selector));
            }
            Some(sel) if sel.validate().is_err() => self.push_str("<error>"),
            Some(sel) => self.push_pairs(sel.match_labels.as_ref(), Order::Key),
        }
    }

    /// Sort unique ingress addresses, preferring each IP over its hostname.
    /// Explicit external IPs are appended in input order, including duplicates.
    pub fn push_load_balancer<'a>(
        &mut self,
        ingress: impl Iterator<Item = (&'a str, &'a str)>,
        external: &[String],
        fallback: &str,
    ) {
        let mut addresses = ingress.filter_map(|(ip, host)| match (ip, host) {
            ("", "") => None,
            ("", host) => Some(host),
            (ip, _) => Some(ip),
        });
        let mut inline = [""; 8];
        let mut count = 0;
        for (slot, addr) in inline.iter_mut().zip(&mut addresses) {
            *slot = addr;
            count += 1;
        }
        let mut heap;
        let sorted = if let Some(extra) = addresses.next() {
            heap = Vec::from(inline);
            heap.push(extra);
            heap.extend(addresses);
            heap.as_mut_slice()
        } else {
            inline.split_at_mut(count).0
        };
        self.push_addresses(sorted, external, fallback);
    }

    fn push_addresses(&mut self, sorted: &mut [&str], external: &[String], fallback: &str) {
        match (&*sorted, external) {
            ([], []) => return self.push_str(fallback),
            ([], [only]) => return self.push_str(only),
            ([only], []) => return self.push_str(only),
            _ => {}
        }
        sorted.sort_unstable();
        let mut text = CellText::new();
        let mut previous = None;
        let unique = sorted
            .iter()
            .copied()
            .filter(|&addr| previous.replace(addr) != Some(addr));
        for addr in unique.chain(external.iter().map(String::as_str)) {
            if text.started {
                text.append(",");
            }
            text.append(addr);
        }
        self.push_str(text.as_str());
    }

    /// The shared prefix leaves role names in sorted order. Merge the one
    /// legacy label at its lexical position, suppressing duplicates.
    pub(super) fn push_node_roles(&mut self, labels: Option<&BTreeMap<String, String>>) {
        let Some(labels) = labels else {
            self.push_str("<none>");
            return;
        };
        let mut legacy = labels
            .get("kubernetes.io/role")
            .map(String::as_str)
            .filter(|v| !v.is_empty());
        let mut roles = CellText::new();
        let mut add = |name: &str| {
            if roles.started {
                roles.append(",");
            }
            roles.append(name);
        };
        for role in labels
            .keys()
            .filter_map(|k| k.strip_prefix("node-role.kubernetes.io/"))
            .filter(|r| !r.is_empty())
        {
            if let Some(name) = legacy.filter(|name| *name <= role) {
                if name != role {
                    add(name);
                }
                legacy = None;
            }
            add(role);
        }
        if let Some(name) = legacy {
            add(name);
        }
        self.push_or(roles.as_str(), "<none>");
    }

    pub(super) fn push_labels(&mut self, labels: Option<&BTreeMap<String, String>>) {
        self.push_pairs(labels, Order::Pair);
    }

    fn push_pairs(&mut self, labels: Option<&BTreeMap<String, String>>, order: Order) {
        match labels.filter(|m| !m.is_empty()) {
            Some(labels) => {
                let mut value = CellText::with_capacity(label_pairs_len(labels));
                if write_label_pairs(&mut value, labels, order).is_ok() {
                    self.push_str(value.as_str());
                } else {
                    self.push_str("<error>");
                }
            }
            None => self.push_str("<none>"),
        }
    }
}

// labels.Set.String sorts complete key=value strings, whereas a
// LabelSelector sorts requirements by key. These differ for prefix keys.
#[derive(Clone, Copy)]
enum Order {
    Key,
    Pair,
}

pub(super) fn format_pairs(labels: &BTreeMap<String, String>) -> String {
    pairs(labels, Order::Pair)
}

pub(super) fn label_pairs(labels: &BTreeMap<String, String>) -> String {
    pairs(labels, Order::Key)
}

fn pairs(labels: &BTreeMap<String, String>, order: Order) -> String {
    let mut out = String::with_capacity(label_pairs_len(labels));
    if write_label_pairs(&mut out, labels, order).is_err() {
        return "<error>".to_owned();
    }
    out
}

fn label_pairs_len(labels: &BTreeMap<String, String>) -> usize {
    labels
        .iter()
        .map(|(k, v)| k.len() + v.len() + 2)
        .sum::<usize>()
        .saturating_sub(1)
}

fn write_label_pairs(
    out: &mut impl std::fmt::Write,
    labels: &BTreeMap<String, String>,
    order: Order,
) -> std::fmt::Result {
    let pairs = labels.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    if matches!(order, Order::Key) || labels.len() < 2 {
        return write_pairs(out, pairs);
    }
    // Valid label keys cannot contain '='. Only a prefix followed by a
    // byte lower than '=' can invert two adjacent entries in key order.
    let needs_sort = labels.keys().zip(labels.keys().skip(1)).any(|(a, b)| {
        b.strip_prefix(a.as_str())
            .and_then(|tail| tail.as_bytes().first())
            .is_some_and(|&ch| ch < b'=')
    });
    if !needs_sort {
        return write_pairs(out, pairs);
    }
    let mut inline = [("", ""); 8];
    let mut heap;
    let sorted = if let Some(dst) = inline.get_mut(..labels.len()) {
        for (slot, pair) in dst.iter_mut().zip(pairs) {
            *slot = pair;
        }
        dst
    } else {
        heap = pairs.collect::<Vec<_>>();
        heap.as_mut_slice()
    };
    sorted.sort_unstable_by(|(a, _), (b, _)| {
        a.bytes()
            .chain(std::iter::once(b'='))
            .cmp(b.bytes().chain(std::iter::once(b'=')))
    });
    write_pairs(out, sorted.iter().copied())
}

fn write_pairs<'a>(
    out: &mut impl std::fmt::Write,
    pairs: impl Iterator<Item = (&'a str, &'a str)>,
) -> std::fmt::Result {
    for (i, (key, value)) in pairs.enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(key)?;
        out.write_char('=')?;
        out.write_str(value)?;
    }
    Ok(())
}

/// `rbac.SubjectsStrings` preserves ordering within each category. A second
/// subject needs a separator even when an earlier subject has an empty name.
pub(super) fn push_rbac_subjects(row: &mut Row, subjects: &[Subject]) {
    let mut users = CellText::new();
    let mut groups = CellText::new();
    let mut accounts = CellText::new();
    for subject in subjects {
        let target = match subject.kind.as_str() {
            "User" => &mut users,
            "Group" => &mut groups,
            "ServiceAccount" => &mut accounts,
            _ => continue,
        };
        if target.started {
            target.append(", ");
        }
        if subject.kind == "ServiceAccount" {
            target.append(&subject.namespace);
            target.append("/");
        }
        target.append(&subject.name);
    }
    for cell in [&users, &groups, &accounts] {
        row.push_str(cell.as_str());
    }
}
