//! White-box regression test for Astra R26 P0-4 (closed in R27): the
//! `retry_pending` CRD LIST invalidates the UNION of vanished and touched
//! two-part groups under ONE fenced publication. The other R27 fixes are
//! covered by `gate.rs` (P1-2), `target.rs` (P1-5 / P1-6) and
//! `tests/suite.rs` (P0-1 .. P0-3, P1-1, P1-3, P1-4).
#![allow(clippy::panic)]

use std::collections::BTreeSet;

use rk_client_remote::RemoteClientConfig;
use rk_informer::ShutdownController;
use serde_json::{Value, json};

use super::{MirrorConfig, MirrorContext, MirrorEngine, invalidate_retry_list_groups};
use crate::discovery::{DiscoveryFilter, GroupCatalog};
use crate::source::ReadOnlySource;
use crate::target::TargetClient;

const A: &str = "a.r27p04.example.io";
const B: &str = "b.r27p04.example.io";
const C: &str = "c.r27p04.example.io";

/// A [`MirrorContext`] whose clusters are unroutable: the code under test
/// only publishes filter edits (no request is ever sent).
fn offline_ctx(filter: DiscoveryFilter) -> (MirrorContext, ShutdownController) {
    let unroutable = || RemoteClientConfig::new("http://127.0.0.1:1").expect("client cfg");
    let src = ReadOnlySource::from_config(unroutable()).expect("ro source");
    let tgt = TargetClient::from_config(unroutable()).expect("target");
    let cfg = MirrorConfig {
        filter,
        ..MirrorConfig::default()
    };
    let engine = MirrorEngine::new(src, tgt, cfg.clone());
    let root = ShutdownController::new();
    let ctx = engine.build_context(
        root.signal(),
        cfg,
        engine.target.clone(),
        crate::preflight::TargetCapabilities::default(),
    );
    (ctx, root)
}

/// Source CRD `<plural>.<group>` serving version `stable` (a retry LIST item).
fn stable_crd(group: &str, plural: &str) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{group}")},
        "spec": {
            "group": group,
            "names": {"plural": plural},
            "versions": [{"name": "stable", "served": true, "storage": true}]
        }
    })
}

/// R27 P0-4: `--exclude-gvr <g>/stable` is resolved (whole group) for
/// groups A, B and C. A retry LIST then shows group A's CRD VANISHED and
/// group B's CRD newly listed (it may make B's rule ambiguous). Both groups
/// fail closed in ONE fenced publication (one epoch bump): a `POST` into B
/// queued behind the invalidation can never observe A invalidated while B's
/// obsolete resolution still stands. Untouched group C keeps its resolution.
#[tokio::test]
async fn r27_p0_04_retry_list_invalidates_vanished_and_touched_groups_in_one_publication() {
    let mut filter = DiscoveryFilter::default();
    for group in [A, B, C] {
        filter.exclude(format!("{group}/stable"));
    }
    let catalog: GroupCatalog = [A, B, C]
        .into_iter()
        .map(|group| {
            (
                group.to_owned(),
                (BTreeSet::from(["stable".to_owned()]), BTreeSet::new()),
            )
        })
        .collect();
    filter
        .resolve_with_catalog(&catalog)
        .expect("every rule resolves to its whole group");
    for group in [A, B, C] {
        assert!(!filter.has_unresolved_rule_for_group(group), "{group}");
    }
    let (ctx, _root) = offline_ctx(filter.clone());
    ctx.target.update_write_filter(filter).await;
    let e0 = ctx.target.protection_epoch();

    let known: BTreeSet<String> = [format!("widgets.{A}"), format!("gadgets.{B}")]
        .into_iter()
        .collect();
    let listed = [stable_crd(B, "gadgets")];
    let invalidated = invalidate_retry_list_groups(&ctx, &known, &listed).await;

    let expected: BTreeSet<String> = [A, B].into_iter().map(str::to_owned).collect();
    assert_eq!(invalidated, expected, "vanished A + touched B");
    assert_eq!(
        ctx.target.protection_epoch(),
        e0 + 1,
        "the union is invalidated by ONE fenced publication"
    );
    let active = ctx.active_filter();
    assert!(
        active.has_unresolved_rule_for_group(A),
        "vanished group A fails closed"
    );
    assert!(
        active.has_unresolved_rule_for_group(B),
        "touched group B fails closed"
    );
    assert!(
        !active.has_unresolved_rule_for_group(C),
        "untouched group C keeps its resolution"
    );
}
