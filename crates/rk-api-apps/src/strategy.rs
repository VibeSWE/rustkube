//! `apps/v1` registry-strategy bookkeeping that upstream keeps in internal
//! fields and only surfaces through the `apps/v1` conversion: the DaemonSet
//! `spec.templateGeneration`, rendered as the
//! `deprecated.daemonset.template.generation` annotation.
//!
//! RustKube stores `apps/v1` objects directly, so the annotation **is** the
//! stored `TemplateGeneration`:
//!
//! * `Convert_v1_DaemonSet_To_apps_DaemonSet`
//!   (`pkg/apis/apps/v1/conversion.go:102-116`) parses it with
//!   `strconv.ParseInt(value, 10, 64)` (a parse failure rejects the request
//!   body) and `Convert_apps_DaemonSet_To_v1_DaemonSet` (`:83-92`) always
//!   writes it back;
//! * `daemonSetStrategy.PrepareForCreate`
//!   (`pkg/registry/apps/daemonset/strategy.go:69-79`) raises it to at least
//!   `1`;
//! * `daemonSetStrategy.PrepareForUpdate` (`:82-110`) ignores the request's
//!   value: it keeps the stored one, `+ 1` when `spec.template` changed;
//! * `daemonSetStatusStrategy.PrepareForUpdate` (`:183-187`) resets the whole
//!   internal spec, so a `/status` write keeps the stored value too.

use std::borrow::Cow;
use std::num::IntErrorKind;

use rk_api_core::template::drop_disabled_template_fields;
use rk_api_meta::ObjectMeta;

use crate::apps_v1::DaemonSet;

/// `appsv1.DeprecatedTemplateGeneration`.
pub const DEPRECATED_TEMPLATE_GENERATION: &str = "deprecated.daemonset.template.generation";

/// Returns `meta` without [`DEPRECATED_TEMPLATE_GENERATION`] for annotation
/// validation, mirroring upstream `Convert_v1_DaemonSet_To_apps_DaemonSet`
/// (`pkg/apis/apps/v1/conversion.go:110-112`) deleting the annotation before
/// internal `ValidateAnnotationsSize` (`apimachinery/pkg/api/validation/objectmeta.go:61`).
#[must_use]
pub fn meta_without_template_generation(meta: &ObjectMeta) -> Cow<'_, ObjectMeta> {
    if !meta
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(DEPRECATED_TEMPLATE_GENERATION))
    {
        return Cow::Borrowed(meta);
    }
    let mut cloned = meta.clone();
    if let Some(a) = cloned.annotations.as_mut() {
        a.remove(DEPRECATED_TEMPLATE_GENERATION);
    }
    Cow::Owned(cloned)
}

/// The `TemplateGeneration` an incoming `apps/v1` DaemonSet converts to: `0`
/// without the annotation, else its `strconv.ParseInt(v, 10, 64)` value.
///
/// # Errors
///
/// The `strconv.ParseInt` error text (`strconv.ParseInt: parsing "abc":
/// invalid syntax` / `value out of range`) for a malformed annotation, quoted
/// with Go's `strconv.Quote` (`strconv/atoi.go:33`, no HTML escaping).
pub fn template_generation(ds: &DaemonSet) -> Result<i64, String> {
    let Some(v) = ds
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DEPRECATED_TEMPLATE_GENERATION))
    else {
        return Ok(0);
    };
    // Go accepts an optional sign and decimal digits only (no `_` in base 10).
    let digits = v.strip_prefix(['+', '-']).unwrap_or(v);
    let parsed = if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        Err("invalid syntax")
    } else {
        v.parse::<i64>().map_err(|e| match e.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
            _ => "invalid syntax",
        })
    };
    parsed.map_err(|why| {
        format!(
            "strconv.ParseInt: parsing {}: {why}",
            rk_api_meta::strconv_quote(v)
        )
    })
}

/// Stored `TemplateGeneration` of an object already accepted by the server
/// (a malformed value, never written by this server, reads as `0`).
fn stored_template_generation(ds: &DaemonSet) -> i64 {
    template_generation(ds).unwrap_or(0)
}

fn set_template_generation(ds: &mut DaemonSet, generation: i64) {
    ds.metadata
        .annotations
        .get_or_insert_with(Default::default)
        .insert(
            DEPRECATED_TEMPLATE_GENERATION.to_owned(),
            generation.to_string(),
        );
}

/// `daemonSetStrategy.PrepareForCreate`
/// (`pkg/registry/apps/daemonset/strategy.go:70-80`):
/// `TemplateGeneration = max(v, 1)` and `pod.DropDisabledTemplateFields`.
pub fn prepare_daemon_set_create(ds: &mut DaemonSet) {
    let generation = stored_template_generation(ds).max(1);
    set_template_generation(ds, generation);
    drop_disabled_template_fields(&mut ds.spec.template, None);
}

/// `daemonSetStrategy.PrepareForUpdate`
/// (`pkg/registry/apps/daemonset/strategy.go:83-114`): strips disabled
/// template fields first (`pod.DropDisabledTemplateFields`, `:87`), starts from
/// the stored `TemplateGeneration` (`0` for a legacy object stored without the
/// annotation, per `Convert_v1_DaemonSet_To_apps_DaemonSet` in
/// `pkg/apis/apps/v1/conversion.go:106-114`), and increments with signed Go
/// two's-complement wrapping (`old + 1`, `:107`) iff
/// `!apiequality.Semantic.DeepEqual(old.Spec.Template, new.Spec.Template)`.
pub fn prepare_daemon_set_update(new: &mut DaemonSet, old: &DaemonSet) {
    drop_disabled_template_fields(&mut new.spec.template, Some(&old.spec.template));
    let mut generation = stored_template_generation(old);
    if !rk_api_meta::semantic_eq(&old.spec.template, &new.spec.template) {
        generation = generation.wrapping_add(1);
    }
    set_template_generation(new, generation);
}

/// `apiequality.Semantic.DeepEqual(old.Spec, new.Spec)` for DaemonSet
/// `metadata.generation` bumps (`pkg/registry/apps/daemonset/strategy.go:106-113`).
#[must_use]
pub fn daemon_set_spec_semantic_eq(a: &DaemonSet, b: &DaemonSet) -> bool {
    rk_api_meta::semantic_eq(&a.spec, &b.spec)
}

/// Normalizes a DaemonSet decoded from storage to match upstream's
/// `Convert_v1_DaemonSet_To_apps_DaemonSet` ->
/// `Convert_apps_DaemonSet_To_v1_DaemonSet` round-trip
/// (`pkg/apis/apps/v1/conversion.go:83-91, 102-116`): a legacy object stored
/// without `deprecated.daemonset.template.generation` has internal
/// `TemplateGeneration = 0` and always surfaces `"0"` on the wire.
pub fn normalize_stored_daemon_set(ds: &mut DaemonSet) {
    let generation = stored_template_generation(ds);
    let canonical = generation.to_string();
    let matches = ds
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DEPRECATED_TEMPLATE_GENERATION))
        .is_some_and(|v| v == &canonical);
    if !matches {
        set_template_generation(ds, generation);
    }
}

/// `daemonSetStatusStrategy.PrepareForUpdate`
/// (`pkg/registry/apps/daemonset/strategy.go:183-187`): a `/status` write keeps
/// the stored `TemplateGeneration` (`0` for a legacy object without it).
pub fn prepare_daemon_set_status_update(new: &mut DaemonSet, old: &DaemonSet) {
    set_template_generation(new, stored_template_generation(old));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ds(ann: Option<&str>) -> DaemonSet {
        let mut d = DaemonSet::default();
        if let Some(v) = ann {
            d.metadata.annotations =
                Some([(DEPRECATED_TEMPLATE_GENERATION.to_owned(), v.to_owned())].into());
        }
        d
    }

    fn tg(d: &DaemonSet) -> Option<&str> {
        d.metadata
            .annotations
            .as_ref()?
            .get(DEPRECATED_TEMPLATE_GENERATION)
            .map(String::as_str)
    }

    #[test]
    fn parse_matches_strconv_parse_int() {
        assert_eq!(template_generation(&ds(None)), Ok(0));
        assert_eq!(template_generation(&ds(Some("007"))), Ok(7));
        assert_eq!(template_generation(&ds(Some("+3"))), Ok(3));
        assert_eq!(template_generation(&ds(Some("-3"))), Ok(-3));
        assert_eq!(
            template_generation(&ds(Some("abc"))),
            Err(r#"strconv.ParseInt: parsing "abc": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some(""))),
            Err(r#"strconv.ParseInt: parsing "": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some("1_0"))),
            Err(r#"strconv.ParseInt: parsing "1_0": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some("99999999999999999999"))),
            Err(
                r#"strconv.ParseInt: parsing "99999999999999999999": value out of range"#
                    .to_owned()
            )
        );
        assert_eq!(
            template_generation(&ds(Some("<>&"))),
            Err(r#"strconv.ParseInt: parsing "<>&": invalid syntax"#.to_owned())
        );
    }

    #[test]
    fn create_sets_at_least_one() {
        for (input, want) in [
            (None, "1"),
            (Some("0"), "1"),
            (Some("-3"), "1"),
            (Some("5"), "5"),
            (Some("007"), "7"),
        ] {
            let mut d = ds(input);
            prepare_daemon_set_create(&mut d);
            assert_eq!(tg(&d), Some(want), "{input:?}");
        }
    }

    #[test]
    fn update_keeps_stored_value_and_bumps_on_template_change() {
        let old = ds(Some("5"));
        let mut same = ds(Some("99"));
        prepare_daemon_set_update(&mut same, &old);
        assert_eq!(tg(&same), Some("5"));
        let mut changed = ds(Some("1"));
        changed.spec.template.spec.hostname = "x".to_owned();
        prepare_daemon_set_update(&mut changed, &old);
        assert_eq!(tg(&changed), Some("6"));
        let mut status = ds(Some("77"));
        prepare_daemon_set_status_update(&mut status, &old);
        assert_eq!(tg(&status), Some("5"));
    }

    #[test]
    fn update_uses_semantic_equality_for_template_changes() {
        use std::collections::BTreeMap;

        use rk_api_core::core_v1::{Container, PodSecurityContext, ResourceRequirements};
        use rk_api_meta::Quantity;

        let mut old = ds(Some("5"));
        old.spec.template.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "nginx".to_owned(),
            resources: ResourceRequirements {
                requests: Some([("cpu".to_owned(), Quantity::parse("1000m").unwrap())].into()),
                limits: Some([("memory".to_owned(), Quantity::parse("1Gi").unwrap())].into()),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        }]);

        // Semantically identical: "1000m" == "1", "1Gi" == "1024Mi",
        // nil annotations/nodeSelector == empty maps.
        let mut equiv = old.clone();
        equiv.spec.template.metadata.annotations = Some(BTreeMap::new());
        equiv.spec.template.spec.node_selector = Some(BTreeMap::new());
        let c = equiv
            .spec
            .template
            .spec
            .containers
            .as_mut()
            .unwrap()
            .first_mut()
            .unwrap();
        c.resources.requests = Some([("cpu".to_owned(), Quantity::parse("1").unwrap())].into());
        c.resources.limits =
            Some([("memory".to_owned(), Quantity::parse("1024Mi").unwrap())].into());
        assert_ne!(old.spec.template, equiv.spec.template);
        assert!(daemon_set_spec_semantic_eq(&old, &equiv));
        prepare_daemon_set_update(&mut equiv, &old);
        assert_eq!(tg(&equiv), Some("5"));

        // Distinct quantity bumps templateGeneration and spec equality fails.
        let mut diff_qty = old.clone();
        diff_qty
            .spec
            .template
            .spec
            .containers
            .as_mut()
            .unwrap()
            .first_mut()
            .unwrap()
            .resources
            .requests = Some([("cpu".to_owned(), Quantity::parse("500m").unwrap())].into());
        assert!(!daemon_set_spec_semantic_eq(&old, &diff_qty));
        prepare_daemon_set_update(&mut diff_qty, &old);
        assert_eq!(tg(&diff_qty), Some("6"));

        // Nil vs non-nil struct pointer differs (Go DeepEqual pointer semantics).
        let mut ptr_diff = old.clone();
        ptr_diff.spec.template.spec.security_context =
            Some(Box::new(PodSecurityContext::default()));
        assert!(!daemon_set_spec_semantic_eq(&old, &ptr_diff));
        prepare_daemon_set_update(&mut ptr_diff, &old);
        assert_eq!(tg(&ptr_diff), Some("6"));
    }

    #[test]
    fn legacy_daemon_set_without_annotation_starts_at_zero() {
        let mut legacy = ds(None);
        // Stored without annotation: PrepareForUpdate keeps 0 when template is
        // unchanged (unlike PrepareForCreate which floors at 1), bumps 0 -> 1
        // on template change, and /status keeps 0.
        let mut unchanged = ds(Some("99"));
        prepare_daemon_set_update(&mut unchanged, &legacy);
        assert_eq!(tg(&unchanged), Some("0"));

        let mut changed = ds(None);
        changed.spec.template.spec.hostname = "x".to_owned();
        prepare_daemon_set_update(&mut changed, &legacy);
        assert_eq!(tg(&changed), Some("1"));

        let mut status = ds(Some("77"));
        prepare_daemon_set_status_update(&mut status, &legacy);
        assert_eq!(tg(&status), Some("0"));

        normalize_stored_daemon_set(&mut legacy);
        assert_eq!(tg(&legacy), Some("0"));
    }
}
