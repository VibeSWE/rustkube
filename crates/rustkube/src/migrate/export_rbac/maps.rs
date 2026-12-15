//! Reverse only fields written by a known publisher. All rewrites start
//! from the live object and flow through normal target storage encoding.

use std::collections::BTreeMap;

use rk_api_core::ConfigMap;
use rk_apiserver::ApiKind;
use rk_apiserver::aggregation::EXTENSION_AUTH_MANAGED_KEYS;
use rk_apiserver::pipeline::publication;
use rustkube_server_single::node_config::LABEL;

use super::{Coverage, Decision, Owner, Residue, decode_typed, has_label};

pub(super) fn decide(
    entry: &'static Residue,
    coverage: Coverage,
    base: Option<&Vec<u8>>,
    raw: &[u8],
    ns: &str,
    name: &str,
    publications: &BTreeMap<String, Vec<u8>>,
) -> Decision {
    let refuse = |reason: &str| {
        Decision::Refuse(format!(
            "ConfigMap {ns}/{name}: {reason}; recover the original import baseline or reconcile the affected fields before rollback"
        ))
    };
    let Ok((mut live, _)) = decode_typed::<ConfigMap>(raw) else {
        return refuse("cannot decode live object");
    };
    if live.metadata.name != name || live.metadata.namespace != ns {
        return refuse("live identity differs from key");
    }
    let original = if let Some(bytes) = base {
        let Ok((cm, _)) = decode_typed::<ConfigMap>(bytes) else {
            return refuse("unreadable baseline");
        };
        if cm.metadata.uid.is_empty()
            || cm.metadata.uid != live.metadata.uid
            || cm.metadata.name != name
            || cm.metadata.namespace != ns
        {
            return refuse("original identity or UID changed");
        }
        Some(cm)
    } else {
        None
    };
    let receipt = publications.get(&publication::key(&live));
    let proven = receipt.is_some_and(|bytes| publication::proves(original.as_ref(), &live, bytes));
    let result = match entry.owner {
        Owner::ClusterCa => root_ca(&mut live, original.as_ref(), coverage, proven),
        Owner::ServerTrust => trust(&mut live, original.as_ref(), coverage, proven),
        Owner::Label(..) => node(
            &mut live,
            original.as_ref(),
            coverage,
            proven,
            receipt.is_some(),
        ),
        _ => Err("unknown publisher"),
    };
    match result {
        Err(reason) => refuse(reason),
        Ok(Action::Keep) => Decision::Live,
        Ok(Action::Drop) => Decision::Drop(entry),
        Ok(Action::Restore) => {
            // Each input may be valid even when their combination is not.
            // Apply the same validation as create before target encoding.
            if !rk_api_core::validation::validate_config_map(&live).is_empty() {
                return refuse(
                    "restored ConfigMap is invalid; check metadata, key collisions and the combined 1 MiB data and binaryData limit",
                );
            }
            live.metadata.resource_version.clear();
            live.stamp_type_meta();
            let mut out = Vec::new();
            if live.encode_for_storage(&mut out).is_err() {
                return refuse("cannot encode restored map");
            }
            Decision::Rewrite(out)
        }
    }
}

enum Action {
    Keep,
    Drop,
    Restore,
}
type ResultAction = Result<Action, &'static str>;

fn disposable(cm: &ConfigMap) -> bool {
    let m = &cm.metadata;
    !m.uid.is_empty()
        && m.generate_name.is_empty()
        && m.deletion_timestamp.is_none()
        && m.deletion_grace_period_seconds.is_none()
        && m.finalizers.is_empty()
        && m.owner_references.is_empty()
        && m.labels.as_ref().is_none_or(BTreeMap::is_empty)
        && m.annotations.as_ref().is_none_or(BTreeMap::is_empty)
        && cm.immutable.is_none()
        && cm.binary_data.as_ref().is_none_or(BTreeMap::is_empty)
}

fn restore_key(
    map: &mut Option<BTreeMap<String, String>>,
    key: &str,
    old: Option<&BTreeMap<String, String>>,
) {
    if let Some(value) = old.and_then(|m| m.get(key)) {
        map.get_or_insert_default()
            .insert(key.to_owned(), value.clone());
    } else if let Some(values) = map {
        values.remove(key);
        if values.is_empty() {
            *map = None;
        }
    }
}

fn trust(
    cm: &mut ConfigMap,
    base: Option<&ConfigMap>,
    coverage: Coverage,
    proven: bool,
) -> ResultAction {
    let old = base.and_then(|b| b.data.as_ref());
    let data = cm.data.as_ref();
    if EXTENSION_AUTH_MANAGED_KEYS
        .iter()
        .all(|&k| data.and_then(|d| d.get(k)) == old.and_then(|d| d.get(k)))
    {
        return Ok(Action::Keep);
    }
    if coverage == Coverage::Unknown || !proven {
        return Err("unproven extension authentication changes");
    }
    for key in EXTENSION_AUTH_MANAGED_KEYS {
        restore_key(&mut cm.data, key, old);
    }
    if base.is_none() && cm.data.is_none() && disposable(cm) {
        return Ok(Action::Drop);
    }
    Ok(Action::Restore)
}

fn node(
    cm: &mut ConfigMap,
    base: Option<&ConfigMap>,
    coverage: Coverage,
    proven: bool,
    recorded: bool,
) -> ResultAction {
    // The node writer compares only data and label before deciding
    // whether to write. Binary-only edits on a no-op are independent.
    if let Some(b) = base {
        if b.data == cm.data
            && b.metadata.labels.as_ref().and_then(|m| m.get(LABEL.0))
                == cm.metadata.labels.as_ref().and_then(|m| m.get(LABEL.0))
            && !proven
        {
            return Ok(Action::Keep);
        }
    } else if !has_label(&cm.metadata, LABEL) && !recorded {
        return Ok(Action::Keep);
    }
    if coverage == Coverage::Unknown || !proven {
        return Err("cannot separate node settings from operator changes");
    }
    restore_key(
        &mut cm.metadata.labels,
        LABEL.0,
        base.and_then(|b| b.metadata.labels.as_ref()),
    );
    if let Some(original) = base {
        cm.data.clone_from(&original.data);
        cm.binary_data.clone_from(&original.binary_data);
        Ok(Action::Restore)
    } else if disposable(cm) {
        Ok(Action::Drop)
    } else {
        Err("generated node settings carry operator metadata")
    }
}

fn root_ca(
    cm: &mut ConfigMap,
    base: Option<&ConfigMap>,
    coverage: Coverage,
    proven: bool,
) -> ResultAction {
    use rk_controller_manager::rootca::{DESCRIPTION, DESCRIPTION_ANNOTATION, ROOT_CA_KEY};
    if coverage != Coverage::All {
        return Err("namespace CA history unavailable");
    }
    let description = cm
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DESCRIPTION_ANNOTATION));
    let published = description.is_some_and(|d| d == DESCRIPTION);
    let data = cm.data.as_ref();
    if let Some(original) = base {
        let old = original.data.as_ref();
        let same_ca = data.and_then(|m| m.get(ROOT_CA_KEY)) == old.and_then(|m| m.get(ROOT_CA_KEY));
        let description_changed = original
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(DESCRIPTION_ANNOTATION))
            != description;
        if same_ca
            && (!published
                || (!description_changed && cm.data == original.data)
                || data.is_some_and(|d| d.len() != 1))
        {
            return Ok(Action::Keep);
        }
    }
    // The publisher replaces all data and the description, leaving
    // everything else alone. Do not guess from optional aggregation trust.
    if !proven
        || !published
        || !data.is_some_and(|d| d.len() == 1 && d.get(ROOT_CA_KEY).is_some_and(|v| !v.is_empty()))
    {
        return Err("cannot separate namespace CA publication from user changes");
    }
    restore_key(
        &mut cm.metadata.annotations,
        DESCRIPTION_ANNOTATION,
        base.and_then(|b| b.metadata.annotations.as_ref()),
    );
    if let Some(original) = base {
        cm.data.clone_from(&original.data);
        return Ok(Action::Restore);
    }
    if disposable(cm) {
        return Ok(Action::Drop);
    }
    Err("namespace CA has no original and is not a disposable publisher copy")
}
