//! Infer whether all satisfiable PV node selector terms pin one node.
use super::{BTreeMap, BTreeSet, LABEL_HOSTNAME, NodeSelectorTerm, PersistentVolume, TOPOLOGY_KEY};

/// Whether a PV's required `nodeAffinity` positively and exclusively pins it
/// to `node`, strictly excludes `node` (pins to other node(s)), or does not
/// establish exclusive ownership (missing, empty/contradictory, unbounded, or
/// multi-node affinity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NodeOwnership {
    ExclusiveLocal,
    OtherNode,
    NotExclusive,
}

/// How one `nodeSelectorTerm` relates to `node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TermOwnership {
    /// The term can match no node (empty, contradictory, or unsatisfiable).
    Empty,
    /// A single key positively pins the term to exactly `[node]`.
    Exclusive,
    /// The term can never match `node`.
    Excludes,
    /// The term may match `node` and possibly other nodes.
    Shared,
}

/// Constraints collected for one node-identifying key. Every constraint stays
/// attached to its own key: a `NotIn` on one key never narrows an `In` set on
/// another (an absent label satisfies `NotIn` on any node that does not carry
/// it, exactly as the scheduler's `MatchNodeSelectorTerms` evaluates it).
#[derive(Default)]
struct KeyConstraint<'a> {
    allowed: Option<BTreeSet<&'a str>>,
    excluded: BTreeSet<&'a str>,
}

impl<'a> KeyConstraint<'a> {
    fn add_in(&mut self, values: &'a [String]) {
        let vals: BTreeSet<&str> = values.iter().map(String::as_str).collect();
        match &mut self.allowed {
            Some(cur) => cur.retain(|v| vals.contains(v)),
            None => self.allowed = Some(vals),
        }
    }

    fn add_not_in(&mut self, values: &'a [String]) {
        self.excluded.extend(values.iter().map(String::as_str));
    }

    /// The node names this key alone admits (`None`: unbounded).
    fn admitted(&self) -> Option<BTreeSet<&'a str>> {
        self.allowed.as_ref().map(|set| {
            set.iter()
                .copied()
                .filter(|v| !self.excluded.contains(v))
                .collect()
        })
    }
}

/// Key ids for the per-key constraint map: (`is_field`, key).
const KEY_HOSTNAME: (bool, &str) = (false, LABEL_HOSTNAME);
const KEY_TOPOLOGY: (bool, &str) = (false, TOPOLOGY_KEY);
const KEY_NODE_NAME: (bool, &str) = (true, "metadata.name");

/// Classifies `term` against `node`. Only `kubernetes.io/hostname`,
/// [`TOPOLOGY_KEY`] (label values are node names) and the `metadata.name`
/// field identify nodes; any other requirement can only narrow the term and
/// is ignored (never widening the inferred node set). Exclusive ownership is
/// proven only when a *single* key positively pins the term to `[node]`.
fn term_ownership(term: &NodeSelectorTerm, node: &str) -> TermOwnership {
    if term.match_expressions.is_empty() && term.match_fields.is_empty() {
        return TermOwnership::Empty;
    }
    let mut keys: BTreeMap<(bool, &str), KeyConstraint<'_>> = BTreeMap::new();
    let mut absent_keys: BTreeSet<&str> = BTreeSet::new();
    let mut present_keys: BTreeSet<&str> = BTreeSet::new();

    for req in &term.match_expressions {
        let id = if req.key == LABEL_HOSTNAME {
            KEY_HOSTNAME
        } else if req.key == TOPOLOGY_KEY {
            KEY_TOPOLOGY
        } else {
            continue;
        };
        match req.operator.as_str() {
            "In" => {
                if req.values.is_empty() {
                    return TermOwnership::Empty;
                }
                present_keys.insert(req.key.as_str());
                keys.entry(id).or_default().add_in(&req.values);
            }
            "NotIn" => keys.entry(id).or_default().add_not_in(&req.values),
            "Exists" | "Gt" | "Lt" => {
                present_keys.insert(req.key.as_str());
            }
            // Satisfiable by any node lacking the label (the scheduler's
            // `MatchNodeSelectorTerms` never assumes `kubernetes.io/hostname`
            // is set), so it is only `Empty` when the same term also requires
            // the key to be present (`In`/`Exists`/`Gt`/`Lt`, checked below).
            "DoesNotExist" => {
                absent_keys.insert(req.key.as_str());
            }
            _ => return TermOwnership::Empty,
        }
    }

    for req in &term.match_fields {
        if req.key != "metadata.name" {
            // Only `metadata.name` is populated on Node field selectors; other
            // keys evaluate as missing (`None`).
            match req.operator.as_str() {
                "NotIn" | "DoesNotExist" => continue,
                _ => return TermOwnership::Empty,
            }
        }
        match req.operator.as_str() {
            "In" => {
                if req.values.is_empty() {
                    return TermOwnership::Empty;
                }
                keys.entry(KEY_NODE_NAME).or_default().add_in(&req.values);
            }
            "NotIn" => keys
                .entry(KEY_NODE_NAME)
                .or_default()
                .add_not_in(&req.values),
            "Exists" | "Gt" | "Lt" => {}
            _ => return TermOwnership::Empty,
        }
    }

    if present_keys.iter().any(|k| absent_keys.contains(k)) {
        return TermOwnership::Empty;
    }

    let mut pins_local = false;
    let mut excludes_local = false;
    for (id, c) in &keys {
        if let Some(set) = c.admitted() {
            if set.is_empty() {
                return TermOwnership::Empty;
            }
            let admits_local = set.contains(node);
            excludes_local |= !admits_local;
            pins_local |= admits_local && set.len() == 1;
        } else if *id != KEY_TOPOLOGY
            && (id.0 || !absent_keys.contains(id.1))
            && c.excluded.contains(node)
        {
            // `NotIn` alone only excludes `node` for keys every node is
            // expected to carry (`metadata.name`, and the kubelet-set
            // hostname label); an absent topology label satisfies it, as
            // does a hostname this term requires to be absent.
            excludes_local = true;
        }
    }
    if excludes_local {
        TermOwnership::Excludes
    } else if pins_local {
        TermOwnership::Exclusive
    } else {
        TermOwnership::Shared
    }
}

pub(super) fn pv_node_ownership(pv: &PersistentVolume, node: &str) -> NodeOwnership {
    let terms = pv
        .spec
        .node_affinity
        .as_deref()
        .and_then(|a| a.required.as_deref())
        .and_then(|r| r.node_selector_terms.as_deref());
    let Some(terms) = terms.filter(|t| !t.is_empty()) else {
        return NodeOwnership::NotExclusive;
    };
    let mut any_non_empty = false;
    let mut all_exclude_node = true;
    let mut all_exclusive = true;

    for term in terms {
        match term_ownership(term, node) {
            TermOwnership::Empty => {}
            TermOwnership::Exclusive => {
                any_non_empty = true;
                all_exclude_node = false;
            }
            TermOwnership::Excludes => {
                any_non_empty = true;
                all_exclusive = false;
            }
            TermOwnership::Shared => {
                any_non_empty = true;
                all_exclude_node = false;
                all_exclusive = false;
            }
        }
    }

    if !any_non_empty {
        return NodeOwnership::NotExclusive;
    }
    if all_exclude_node {
        return NodeOwnership::OtherNode;
    }
    if all_exclusive {
        NodeOwnership::ExclusiveLocal
    } else {
        NodeOwnership::NotExclusive
    }
}
