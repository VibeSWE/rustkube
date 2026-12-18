//! RESTMapper resolving resource tokens, GVKs, shortnames, and categories.

use kctl_openapi::GvkRef;

use crate::builtin::builtin_resources;
use crate::error::{DiscoveryError, DiscoveryErrorKind, err_cold};
use crate::types::{ApiResource, DiscoverySnapshot};

#[derive(Copy, Clone)]
enum MatchKind {
    Resource,
    Singular,
    Kind,
    ShortName,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum GroupMatch {
    Exact,
    Prefix,
}

struct ParsedToken<'a> {
    name: &'a str,
    version: Option<&'a str>,
    group: Option<String>,
}

/// Indexed mapping from kubectl resource tokens / GVKs to discovered REST resources.
#[derive(Clone, Debug)]
pub struct RestMapper {
    resources: Vec<ApiResource>,
    api_versions: Vec<String>,
    order: Vec<usize>,
}

impl RestMapper {
    /// Builds a mapper from a discovery snapshot.
    #[must_use]
    pub fn from_snapshot(snapshot: &DiscoverySnapshot) -> Self {
        let mut versions = snapshot.api_versions.clone();
        collect_resource_versions(&snapshot.resources, &mut versions);
        Self::from_resources_internal(snapshot.resources.clone(), versions)
    }

    /// Alias for [`Self::from_snapshot`].
    #[must_use]
    pub fn new(snapshot: &DiscoverySnapshot) -> Self {
        Self::from_snapshot(snapshot)
    }

    /// Builds a mapper directly from a resource list, deriving API versions from the resources.
    #[must_use]
    pub fn from_resources(resources: Vec<ApiResource>) -> Self {
        let mut versions = Vec::new();
        collect_resource_versions(&resources, &mut versions);
        Self::from_resources_internal(resources, versions)
    }

    /// Returns the built-in offline catalog for `--dry-run=client` and offline operations.
    #[must_use]
    pub fn builtin_offline() -> Self {
        Self::from_resources(builtin_resources())
    }

    fn from_resources_internal(
        mut resources: Vec<ApiResource>,
        mut api_versions: Vec<String>,
    ) -> Self {
        resources.sort_by(|left, right| {
            left.group
                .cmp(&right.group)
                .then_with(|| left.version.cmp(&right.version))
                .then_with(|| left.resource.cmp(&right.resource))
                .then_with(|| left.kind.cmp(&right.kind))
        });
        api_versions.retain(|version| !version.is_empty());
        api_versions.sort();
        api_versions.dedup();
        let mut order: Vec<usize> = (0..resources.len()).collect();
        order.sort_by(|&left, &right| {
            let Some(left_resource) = resources.get(left) else {
                return core::cmp::Ordering::Equal;
            };
            let Some(right_resource) = resources.get(right) else {
                return core::cmp::Ordering::Equal;
            };
            preference_key(left_resource)
                .cmp(&preference_key(right_resource))
                .then_with(|| left.cmp(&right))
        });
        Self {
            resources,
            api_versions,
            order,
        }
    }

    /// Resolves a kubectl resource token using upstream precedence:
    /// exact resource, case-insensitive singular, case-insensitive kind, then shortnames.
    ///
    /// Tokens may be qualified as `resource.group` or `resource.version.group`.
    ///
    /// # Errors
    /// Returns [`DiscoveryErrorKind::UnknownResource`] when no resource matches.
    pub fn resolve(&self, token: &str) -> Result<&ApiResource, DiscoveryError> {
        self.resolve_internal(token).map(|(resource, _)| resource)
    }

    /// Resolves a kubectl resource token and reports lower-priority ambiguous shortname matches.
    ///
    /// When `token` is resolved via shortnames and matches multiple distinct
    /// `(group, resource)` pairs, the preferred candidate is returned first (core group first,
    /// then lexicographical by group and resource name) and one warning is produced for every
    /// remaining candidate.
    ///
    /// # Errors
    /// Returns [`DiscoveryErrorKind::UnknownResource`] when no resource matches.
    pub fn resolve_with_warnings(
        &self,
        token: &str,
    ) -> Result<(ApiResource, Vec<String>), DiscoveryError> {
        let (resource, warnings) = self.resolve_internal(token)?;
        Ok((resource.clone(), warnings))
    }

    fn resolve_internal(&self, token: &str) -> Result<(&ApiResource, Vec<String>), DiscoveryError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(err_cold(
                DiscoveryErrorKind::UnknownResource,
                "empty resource type",
            ));
        }
        let parsed = parse_token(trimmed);
        for kind in [MatchKind::Resource, MatchKind::Singular, MatchKind::Kind] {
            if let Some(resource) = self.find_matching(&parsed, kind) {
                return Ok((resource, Vec::new()));
            }
        }
        let candidates = self.short_name_candidates(&parsed);
        if let Some(&first) = candidates.first() {
            let mut warnings = Vec::with_capacity(candidates.len().saturating_sub(1));
            for candidate in candidates.iter().skip(1) {
                let warning = if candidate.group.is_empty() {
                    format!(
                        "short name \"{trimmed}\" could also match lower priority resource {}",
                        candidate.resource
                    )
                } else {
                    format!(
                        "short name \"{trimmed}\" could also match lower priority resource {}.{}",
                        candidate.resource, candidate.group
                    )
                };
                warnings.push(warning);
            }
            return Ok((first, warnings));
        }
        if parsed
            .group
            .as_deref()
            .is_some_and(|group| !group.is_empty())
        {
            for kind in [
                MatchKind::Resource,
                MatchKind::Singular,
                MatchKind::Kind,
                MatchKind::ShortName,
            ] {
                if let Some(resource) = self.find_prefix_matching(&parsed, kind) {
                    return Ok((resource, Vec::new()));
                }
            }
        }
        Err(err_cold(
            DiscoveryErrorKind::UnknownResource,
            format!("the server doesn't have a resource type \"{trimmed}\""),
        ))
    }

    fn short_name_candidates(&self, token: &ParsedToken<'_>) -> Vec<&ApiResource> {
        let mut candidates: Vec<&ApiResource> = Vec::new();
        for &index in &self.order {
            let Some(resource) = self.resources.get(index) else {
                continue;
            };
            if !token_matches(resource, token, MatchKind::ShortName, GroupMatch::Exact) {
                continue;
            }
            if let Some(position) = candidates.iter().position(|existing| {
                existing.group.eq_ignore_ascii_case(&resource.group)
                    && existing.resource.eq_ignore_ascii_case(&resource.resource)
            }) {
                let existing_preferred = candidates
                    .get(position)
                    .is_some_and(|existing| existing.preferred);
                if resource.preferred && !existing_preferred {
                    if let Some(slot) = candidates.get_mut(position) {
                        *slot = resource;
                    }
                }
                continue;
            }
            candidates.push(resource);
        }
        candidates.sort_by(|left, right| {
            u8::from(!left.group.is_empty())
                .cmp(&u8::from(!right.group.is_empty()))
                .then_with(|| left.group.cmp(&right.group))
                .then_with(|| left.resource.cmp(&right.resource))
        });
        candidates
    }

    fn find_matching(&self, token: &ParsedToken<'_>, kind: MatchKind) -> Option<&ApiResource> {
        for &index in &self.order {
            let Some(resource) = self.resources.get(index) else {
                continue;
            };
            if !token_matches(resource, token, kind, GroupMatch::Exact) {
                continue;
            }
            return Some(resource);
        }
        None
    }

    fn find_prefix_matching(
        &self,
        token: &ParsedToken<'_>,
        kind: MatchKind,
    ) -> Option<&ApiResource> {
        for &index in &self.order {
            let Some(resource) = self.resources.get(index) else {
                continue;
            };
            if !token_matches(resource, token, kind, GroupMatch::Prefix) {
                continue;
            }
            return Some(resource);
        }
        None
    }

    /// Resolves an exact group/version/kind identity to its REST resource.
    #[must_use]
    pub fn resolve_gvk(&self, gvk: GvkRef<'_>) -> Option<&ApiResource> {
        for &index in &self.order {
            let Some(resource) = self.resources.get(index) else {
                continue;
            };
            if resource.group != gvk.group {
                continue;
            }
            if !gvk.version.is_empty() && resource.version != gvk.version {
                continue;
            }
            if !resource.kind.eq_ignore_ascii_case(gvk.kind) {
                continue;
            }
            return Some(resource);
        }
        None
    }

    /// Expands a category (for example `all`) into matching resources, preferring one version
    /// per group/resource tuple.
    #[must_use]
    pub fn expand_category(&self, category: &str) -> Vec<&ApiResource> {
        let mut expanded: Vec<&ApiResource> = Vec::new();
        let mut seen: Vec<(&str, &str)> = Vec::new();
        for &index in &self.order {
            let Some(resource) = self.resources.get(index) else {
                continue;
            };
            let matches = resource
                .categories
                .iter()
                .any(|value| value.eq_ignore_ascii_case(category));
            if !matches {
                continue;
            }
            let key = (resource.group.as_str(), resource.resource.as_str());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            expanded.push(resource);
        }
        expanded
    }

    /// Lists all discovered resources for `api-resources`.
    #[must_use]
    pub fn list_resources(&self) -> &[ApiResource] {
        &self.resources
    }

    /// Lists all sorted discovered group/version strings for `api-versions`.
    #[must_use]
    pub fn list_api_versions(&self) -> Vec<String> {
        self.api_versions.clone()
    }

    /// Borrows all sorted discovered group/version strings without cloning.
    #[must_use]
    pub fn api_versions(&self) -> &[String] {
        &self.api_versions
    }
}

impl From<&DiscoverySnapshot> for RestMapper {
    fn from(snapshot: &DiscoverySnapshot) -> Self {
        Self::from_snapshot(snapshot)
    }
}

impl From<DiscoverySnapshot> for RestMapper {
    fn from(snapshot: DiscoverySnapshot) -> Self {
        Self::from_snapshot(&snapshot)
    }
}

fn collect_resource_versions(resources: &[ApiResource], out: &mut Vec<String>) {
    for resource in resources {
        out.push(resource.api_version());
    }
}

fn preference_key(resource: &ApiResource) -> (u8, u8) {
    (
        u8::from(!resource.preferred),
        u8::from(!resource.group.is_empty()),
    )
}

fn parse_token(token: &str) -> ParsedToken<'_> {
    let mut parts = token.split('.');
    let name = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    let (version, group) = match rest.as_slice() {
        [] => (None, None),
        [single] => {
            if is_version_like(single) {
                (Some(*single), None)
            } else {
                (None, Some((*single).to_owned()))
            }
        }
        [first, tail @ ..] => {
            if is_version_like(first) {
                let group_text = tail.join(".");
                let group = if group_text.is_empty() {
                    None
                } else {
                    Some(group_text)
                };
                (Some(*first), group)
            } else {
                (None, Some(rest.join(".")))
            }
        }
    };
    ParsedToken {
        name,
        version,
        group,
    }
}

fn is_version_like(segment: &str) -> bool {
    let mut chars = segment.chars();
    matches!(chars.next(), Some('v')) && matches!(chars.next(), Some(byte) if byte.is_ascii_digit())
}

fn token_matches(
    resource: &ApiResource,
    token: &ParsedToken<'_>,
    kind: MatchKind,
    group_match: GroupMatch,
) -> bool {
    let name_matches = match kind {
        MatchKind::Resource => resource.resource == token.name,
        MatchKind::Singular => resource.singular_name.eq_ignore_ascii_case(token.name),
        MatchKind::Kind => resource.kind.eq_ignore_ascii_case(token.name),
        MatchKind::ShortName => resource
            .short_names
            .iter()
            .any(|short| short.eq_ignore_ascii_case(token.name)),
    };
    if !name_matches {
        return false;
    }
    if let Some(version) = token.version {
        if resource.version != version {
            return false;
        }
    }
    if let Some(group) = token.group.as_deref() {
        let group_matches = match group_match {
            GroupMatch::Exact => resource.group == group,
            GroupMatch::Prefix => resource
                .group
                .get(..group.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(group)),
        };
        if !group_matches {
            return false;
        }
    }
    true
}
