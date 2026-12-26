//! F-036: the D-7b precheck and the import restore of exported PVs.

use rk_api_core::{
    LocalVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, VolumeNodeAffinity,
};

use super::*;

const MARKER: &str = "rustkube.io/exported-local-pv";
const MARKER_UID: &str = "rustkube.io/exported-local-pv-uid";

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rk-f036-{tag}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&d));
    std::fs::create_dir_all(d.join("pvc-rk-0")).unwrap();
    d
}

/// A classless `spec.local` PV as `export-snapshot` writes it; `marker`
/// is the `<node>:<path>` value (or `None` for no annotations).
fn local_pv(path: &str, marker: Option<String>) -> PersistentVolume {
    let mut pv = PersistentVolume::default();
    pv.metadata.name = "pvc-rk-0".to_owned();
    pv.metadata.uid = "uid-pv".to_owned();
    pv.metadata.annotations = marker.map(|m| {
        BTreeMap::from([
            (MARKER.to_owned(), m),
            (MARKER_UID.to_owned(), "uid-pv".to_owned()),
        ])
    });
    pv.spec.persistent_volume_source.local = Some(Box::new(LocalVolumeSource {
        path: path.to_owned(),
        ..LocalVolumeSource::default()
    }));
    pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(NodeSelector {
            node_selector_terms: Some(vec![NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: "kubernetes.io/hostname".to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["node-1".to_owned()],
                }],
                match_fields: Vec::new(),
            }]),
        })),
    }));
    pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv
}

#[test]
fn verified_marker_with_an_existing_directory_passes_and_is_restored() {
    let d = scratch("ok");
    let path = d.join("pvc-rk-0").to_str().unwrap().to_owned();
    let pv = local_pv(&path, Some(format!("node-1:{path}")));
    assert!(check_pv_adoption_guard(&pv, Some("node-1")).is_none());
    let (bytes, marker) = restore_exported(&pv).unwrap().unwrap();
    assert_eq!(
        (marker.node.as_str(), marker.path.as_str()),
        ("node-1", path.as_str())
    );
    let back = PersistentVolume::decode_from_storage(&bytes, &storage_opts()).unwrap();
    let csi = back.spec.persistent_volume_source.csi.as_ref().unwrap();
    assert_eq!(csi.driver, LOCAL_CSI_DRIVER);
    assert_eq!(csi.volume_handle, "pvc-rk-0");
    let attrs = csi.volume_attributes.as_ref().unwrap();
    assert_eq!(attrs.get(CTX_PATH), Some(&path));
    assert_eq!(
        attrs.get(CTX_ORIGIN).map(String::as_str),
        Some("provisioned")
    );
    // F-084: what the marker node's driver needs to re-seed its record.
    for (k, v) in [
        (rk_csi_local::local_path::CTX_RESTORED_NODE, "node-1"),
        (rk_csi_local::local_path::CTX_RESTORED_PV_UID, "uid-pv"),
    ] {
        assert_eq!(attrs.get(k).map(String::as_str), Some(v), "{k}");
    }
    assert!(back.spec.persistent_volume_source.local.is_none());
    assert!(back.metadata.annotations.is_none(), "the marker is dropped");
    assert_eq!(back.metadata.uid, "uid-pv");
    assert_eq!(back.spec.persistent_volume_reclaim_policy, "Retain");
    // RustKube's default class is also named `local-path`: the marker decides.
    let mut classed = pv;
    classed.spec.storage_class_name = "local-path".to_owned();
    assert!(check_pv_adoption_guard(&classed, Some("node-1")).is_none());
    let (bytes, _) = restore_exported(&classed).unwrap().unwrap();
    let back = PersistentVolume::decode_from_storage(&bytes, &storage_opts()).unwrap();
    assert!(back.spec.persistent_volume_source.csi.is_some());
    assert_eq!(back.spec.storage_class_name, "local-path");
    drop(std::fs::remove_dir_all(&d));
}

#[test]
fn tampered_marker_missing_directory_and_unmarked_pv_are_refused() {
    let d = scratch("neg");
    let path = d.join("pvc-rk-0").to_str().unwrap().to_owned();
    let other = d.to_str().unwrap().to_owned();
    let missing = d.join("gone").to_str().unwrap().to_owned();
    let mut wrong_uid = local_pv(&path, Some(format!("node-1:{path}")));
    wrong_uid.metadata.uid = "uid-other".to_owned();
    let mut symlinked = local_pv(&d.join("link").to_string_lossy(), None);
    std::os::unix::fs::symlink(&path, d.join("link")).unwrap();
    let link = d.join("link").to_str().unwrap().to_owned();
    symlinked.metadata.annotations = Some(BTreeMap::from([
        (MARKER.to_owned(), format!("node-1:{link}")),
        (MARKER_UID.to_owned(), "uid-pv".to_owned()),
    ]));
    for (what, pv, needle) in [
        (
            "wrong node",
            local_pv(&path, Some(format!("node-2:{path}"))),
            "marker refused",
        ),
        (
            "wrong path",
            local_pv(&path, Some(format!("node-1:{other}"))),
            "marker refused",
        ),
        ("wrong uid", wrong_uid, "marker refused"),
        (
            "missing directory",
            local_pv(&missing, Some(format!("node-1:{missing}"))),
            "does not exist",
        ),
        ("symlinked directory", symlinked, "does not exist"),
        ("unmarked", local_pv(&path, None), "not adoptable"),
        (
            "local-path class, tampered",
            {
                let mut pv = local_pv(&path, Some(format!("node-2:{path}")));
                pv.spec.storage_class_name = "local-path".to_owned();
                pv
            },
            "marker refused",
        ),
    ] {
        let issue =
            check_pv_adoption_guard(&pv, Some("node-1")).unwrap_or_else(|| panic!("{what} passed"));
        assert!(issue.reason.contains(needle), "{what}: {}", issue.reason);
        assert_eq!(issue.source_form, "local", "{what}");
        if what != "missing directory" && what != "symlinked directory" {
            assert_eq!(restore_exported(&pv).unwrap(), None, "{what} restored");
        }
    }
    drop(std::fs::remove_dir_all(&d));
}
/// F-077: the import checks a marker's directory only on the node the
/// marker names. Before, it checked the IMPORTING host's disk: a PV
/// pinned to node-2 was "verified" by an unrelated same-path directory on
/// node-1, and a valid PV whose data lives on node-2 was refused there.
#[test]
fn f077_marker_directory_is_checked_only_on_the_marker_node() {
    let d = scratch("f077");
    let here = d.join("pvc-rk-0").to_str().unwrap().to_owned();
    let gone = d.join("gone").to_str().unwrap().to_owned();
    let on_node = |node: &str, path: &str| {
        let mut pv = local_pv(path, Some(format!("{node}:{path}")));
        let terms = pv
            .spec
            .node_affinity
            .as_mut()
            .unwrap()
            .required
            .as_mut()
            .unwrap();
        terms.node_selector_terms.as_mut().unwrap()[0].match_expressions[0].values =
            vec![node.to_owned()];
        pv
    };
    // node-2's PV whose path happens to exist on this (node-1) host is
    // not "verified" here: restored, but pending node-2's own check.
    // node-2's PV whose path does not exist here is not refused either.
    for (what, pv) in [
        ("same path exists here", on_node("node-2", &here)),
        ("absent here", on_node("node-2", &gone)),
    ] {
        for local in [Some("node-1"), None] {
            assert_eq!(
                check_pv_adoption_guard(&pv, local),
                None,
                "{what} {local:?}"
            );
            let (_, m) = restore_exported(&pv).unwrap().unwrap();
            assert_eq!(m.node, "node-2", "{what}");
            assert_ne!(
                local,
                Some(m.node.as_str()),
                "{what}: must be reported pending"
            );
        }
    }
    // On the marker's own node the directory is still required.
    let issue = check_pv_adoption_guard(&on_node("node-2", &gone), Some("node-2"))
        .expect("missing directory on its own node passed");
    assert!(issue.reason.contains("does not exist"), "{}", issue.reason);
    assert!(check_pv_adoption_guard(&on_node("node-2", &here), Some("node-2")).is_none());
    // A marker contradicting its own spec is refused wherever it is checked.
    let mut tampered = on_node("node-2", &here);
    tampered.metadata.uid = "uid-other".to_owned();
    for local in [Some("node-1"), Some("node-2"), None] {
        let issue = check_pv_adoption_guard(&tampered, local).expect("tampered passed");
        assert!(issue.reason.contains("marker refused"), "{}", issue.reason);
        assert_eq!(restore_exported(&tampered).unwrap(), None);
    }
    drop(std::fs::remove_dir_all(&d));
}
