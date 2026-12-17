//! Aggregated Discovery v2 client with automatic legacy `/api` + `/apis` fallback.

use kctl_client::{KubeClient, RawResponse, core_version_path, group_version_path};
use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, parse_json};
use kctl_wire::MIME_JSON;

use crate::error::{DiscoveryError, DiscoveryErrorKind, err_cold};
use crate::now_unix_secs;
use crate::types::{ApiResource, DiscoverySnapshot, ResourceScope};

/// Accept header requesting aggregated discovery v2/v2beta1 with a legacy JSON fallback.
pub const ACCEPT_AGGREGATED_DISCOVERY_V2: &str = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json";

const AGGREGATED_KIND: &str = "APIGroupDiscoveryList";

struct ParsedTokenNames {
    short_names: Vec<String>,
    categories: Vec<String>,
    verbs: Vec<String>,
    subresources: Vec<String>,
}

/// Fetches a fresh discovery snapshot, optionally revalidating ETags from `prev`.
///
/// Sends conditional `GET /api` and `GET /apis` requests with the aggregated discovery v2/v2beta1
/// Accept header. When both roots return `304 Not Modified` and `prev` is available, the existing
/// snapshot is returned with a refreshed timestamp. Older clusters that answer with legacy
/// `APIVersions` / `APIGroupList` documents transparently fall back to per-group REST discovery.
///
/// # Errors
/// Returns [`DiscoveryErrorKind::Http`] for failed requests and [`DiscoveryErrorKind::Decode`] for
/// malformed discovery JSON.
pub async fn fetch_discovery(
    client: &KubeClient,
    prev: Option<&DiscoverySnapshot>,
) -> Result<DiscoverySnapshot, DiscoveryError> {
    let etag_api = prev.and_then(|snapshot| snapshot.etag_api.as_deref());
    let etag_apis = prev.and_then(|snapshot| snapshot.etag_apis.as_deref());
    let mut response_api = fetch_root(client, "/api", etag_api).await?;
    let mut response_apis = fetch_root(client, "/apis", etag_apis).await?;

    let api_not_modified = response_api.is_not_modified();
    let apis_not_modified = response_apis.is_not_modified();
    if api_not_modified && apis_not_modified {
        if let Some(snapshot) = prev {
            let mut refreshed = snapshot.clone();
            refreshed.fetched_unix_secs = now_unix_secs();
            return Ok(refreshed);
        }
        response_api = fetch_root(client, "/api", None).await?;
        response_apis = fetch_root(client, "/apis", None).await?;
    } else {
        if api_not_modified {
            response_api = fetch_root(client, "/api", None).await?;
        }
        if apis_not_modified {
            response_apis = fetch_root(client, "/apis", None).await?;
        }
    }

    let etag_api = response_api.etag().map(str::to_owned);
    let etag_apis = response_apis.etag().map(str::to_owned);
    let api_doc = parse_response_doc(&response_api, "/api")?;
    let apis_doc = parse_response_doc(&response_apis, "/apis")?;

    let (resources, api_versions) = if is_aggregated(&api_doc) && is_aggregated(&apis_doc) {
        let (mut resources, mut versions) = parse_aggregated_list(&api_doc, true)?;
        let (group_resources, group_versions) = parse_aggregated_list(&apis_doc, false)?;
        resources.extend(group_resources);
        versions.extend(group_versions);
        (resources, versions)
    } else {
        fetch_legacy(client, &api_doc, &apis_doc).await?
    };

    Ok(DiscoverySnapshot {
        resources,
        api_versions: normalize_versions(api_versions),
        etag_api,
        etag_apis,
        fetched_unix_secs: now_unix_secs(),
    })
}

async fn fetch_root(
    client: &KubeClient,
    path: &str,
    if_none_match: Option<&str>,
) -> Result<RawResponse, DiscoveryError> {
    client
        .raw_get(path, ACCEPT_AGGREGATED_DISCOVERY_V2, if_none_match)
        .await
        .map_err(|error| {
            err_cold(
                DiscoveryErrorKind::Http,
                format!("discovery GET {path} failed: {error}"),
            )
        })
}

async fn fetch_legacy_child(client: &KubeClient, path: &str) -> Result<DynDoc, DiscoveryError> {
    let response = client
        .raw_get(path, MIME_JSON, None)
        .await
        .map_err(|error| {
            err_cold(
                DiscoveryErrorKind::Http,
                format!("legacy discovery GET {path} failed: {error}"),
            )
        })?;
    parse_response_doc(&response, path)
}

fn parse_response_doc(response: &RawResponse, path: &str) -> Result<DynDoc, DiscoveryError> {
    if response.is_not_modified() {
        return Err(err_cold(
            DiscoveryErrorKind::Decode,
            format!("unexpected 304 Not Modified for discovery path {path}"),
        ));
    }
    parse_json(response.body(), ParseLimits::default()).map_err(|error| {
        err_cold(
            DiscoveryErrorKind::Decode,
            format!("discovery JSON at {path} failed to parse: {error}"),
        )
    })
}

fn is_aggregated(doc: &DynDoc) -> bool {
    field_str(doc, doc.root(), "kind") == Some(AGGREGATED_KIND)
}

fn field_str<'a>(doc: &'a DynDoc, node: NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(node, key).and_then(|value| doc.as_str(value))
}

fn nested_str<'a>(doc: &'a DynDoc, node: NodeId, outer: &str, inner: &str) -> Option<&'a str> {
    doc.get_field(node, outer)
        .and_then(|parent| field_str(doc, parent, inner))
}

fn string_array(doc: &DynDoc, node: NodeId, key: &str) -> Vec<String> {
    let Some(array_id) = doc.get_field(node, key) else {
        return Vec::new();
    };
    let Some(items) = doc.array(array_id) else {
        return Vec::new();
    };
    let mut values = Vec::with_capacity(items.len());
    for &item in items {
        if let Some(text) = doc.as_str(item) {
            values.push(text.to_owned());
        }
    }
    values
}

fn parse_scope(doc: &DynDoc, node: NodeId, namespaced_fallback: bool) -> ResourceScope {
    if let Some(scope) = field_str(doc, node, "scope") {
        if scope.eq_ignore_ascii_case("cluster") {
            return ResourceScope::Cluster;
        }
        if scope.eq_ignore_ascii_case("namespaced") {
            return ResourceScope::Namespaced;
        }
    }
    if let Some(namespaced) = doc
        .get_field(node, "namespaced")
        .and_then(|value| doc.as_bool(value))
    {
        return if namespaced {
            ResourceScope::Namespaced
        } else {
            ResourceScope::Cluster
        };
    }
    if namespaced_fallback {
        ResourceScope::Namespaced
    } else {
        ResourceScope::Cluster
    }
}

fn derive_singular(resource: &str, kind: &str) -> String {
    if !kind.is_empty() {
        return kind.to_ascii_lowercase();
    }
    resource
        .strip_suffix('s')
        .filter(|value| !value.is_empty())
        .unwrap_or(resource)
        .to_owned()
}

fn parse_subresources(doc: &DynDoc, node: NodeId) -> Vec<String> {
    let Some(array_id) = doc.get_field(node, "subresources") else {
        return Vec::new();
    };
    let Some(items) = doc.array(array_id) else {
        return Vec::new();
    };
    let mut values = Vec::with_capacity(items.len());
    for &item in items {
        if let Some(text) = doc.as_str(item) {
            if !text.is_empty() {
                values.push(text.to_owned());
            }
            continue;
        }
        if let Some(name) =
            field_str(doc, item, "subresource").or_else(|| field_str(doc, item, "name"))
        {
            if !name.is_empty() {
                values.push(name.to_owned());
            }
        }
    }
    values
}

fn parse_aggregated_list(
    doc: &DynDoc,
    core_root: bool,
) -> Result<(Vec<ApiResource>, Vec<String>), DiscoveryError> {
    let root = doc.root();
    let items_id = doc.get_field(root, "items").ok_or_else(|| {
        err_cold(
            DiscoveryErrorKind::Decode,
            "aggregated discovery document is missing `items`",
        )
    })?;
    let items = doc.array(items_id).ok_or_else(|| {
        err_cold(
            DiscoveryErrorKind::Decode,
            "aggregated discovery `items` is not an array",
        )
    })?;
    let mut resources = Vec::new();
    let mut api_versions = Vec::new();
    for &item in items {
        let group_name = nested_str(doc, item, "metadata", "name").unwrap_or("");
        let group = if core_root {
            String::new()
        } else {
            group_name.to_owned()
        };
        let preferred_marker = field_str(doc, item, "preferredVersion").map(str::to_owned);
        parse_aggregated_versions(
            doc,
            item,
            &group,
            preferred_marker.as_deref(),
            &mut resources,
            &mut api_versions,
        )?;
    }
    Ok((resources, api_versions))
}

fn parse_aggregated_versions(
    doc: &DynDoc,
    group_item: NodeId,
    group: &str,
    preferred_marker: Option<&str>,
    resources: &mut Vec<ApiResource>,
    api_versions: &mut Vec<String>,
) -> Result<(), DiscoveryError> {
    let Some(versions_id) = doc.get_field(group_item, "versions") else {
        return Ok(());
    };
    let versions = doc.array(versions_id).ok_or_else(|| {
        err_cold(
            DiscoveryErrorKind::Decode,
            "APIGroupDiscovery `versions` is not an array",
        )
    })?;
    for (version_index, &version_item) in versions.iter().enumerate() {
        let Some(version) = field_str(doc, version_item, "version") else {
            continue;
        };
        if version.is_empty() {
            continue;
        }
        api_versions.push(api_version_string(group, version));
        let preferred = preferred_marker.map_or(version_index == 0, |marked| marked == version);
        let version_owned = version.to_owned();
        let Some(resources_id) = doc.get_field(version_item, "resources") else {
            continue;
        };
        let resource_items = doc.array(resources_id).ok_or_else(|| {
            err_cold(
                DiscoveryErrorKind::Decode,
                "APIVersionDiscovery `resources` is not an array",
            )
        })?;
        for &resource_item in resource_items {
            if let Some(resource) =
                parse_aggregated_resource(doc, resource_item, group, &version_owned, preferred)?
            {
                resources.push(resource);
            }
        }
    }
    Ok(())
}

fn parse_aggregated_resource(
    doc: &DynDoc,
    node: NodeId,
    group: &str,
    version: &str,
    preferred: bool,
) -> Result<Option<ApiResource>, DiscoveryError> {
    let Some(resource) = field_str(doc, node, "resource").or_else(|| field_str(doc, node, "name"))
    else {
        return Ok(None);
    };
    if resource.is_empty() || resource.contains('/') {
        return Ok(None);
    }
    let kind = nested_str(doc, node, "responseKind", "kind")
        .or_else(|| field_str(doc, node, "kind"))
        .unwrap_or("")
        .to_owned();
    let singular = field_str(doc, node, "singularResource")
        .or_else(|| field_str(doc, node, "singularName"))
        .filter(|value| !value.is_empty())
        .map_or_else(|| derive_singular(resource, &kind), str::to_owned);
    let scope = parse_scope(doc, node, true);
    let names = ParsedTokenNames {
        short_names: string_array(doc, node, "shortNames"),
        categories: string_array(doc, node, "categories"),
        verbs: string_array(doc, node, "verbs"),
        subresources: parse_subresources(doc, node),
    };
    Ok(Some(ApiResource {
        group: group.to_owned(),
        version: version.to_owned(),
        resource: resource.to_owned(),
        singular_name: singular,
        kind,
        scope,
        short_names: names.short_names,
        categories: names.categories,
        verbs: names.verbs,
        subresources: names.subresources,
        preferred,
    }))
}

async fn fetch_legacy(
    client: &KubeClient,
    api_doc: &DynDoc,
    apis_doc: &DynDoc,
) -> Result<(Vec<ApiResource>, Vec<String>), DiscoveryError> {
    let mut resources = Vec::new();
    let mut api_versions = Vec::new();
    fetch_legacy_core(client, api_doc, &mut resources, &mut api_versions).await?;
    fetch_legacy_groups(client, apis_doc, &mut resources, &mut api_versions).await?;
    Ok((resources, api_versions))
}

async fn fetch_legacy_core(
    client: &KubeClient,
    api_doc: &DynDoc,
    resources: &mut Vec<ApiResource>,
    api_versions: &mut Vec<String>,
) -> Result<(), DiscoveryError> {
    let mut versions = string_array(api_doc, api_doc.root(), "versions");
    if versions.is_empty() {
        versions.push("v1".to_owned());
    }
    for (index, version) in versions.iter().enumerate() {
        if version.is_empty() {
            continue;
        }
        let path = core_version_path(version);
        let list_doc = fetch_legacy_child(client, &path).await?;
        let preferred = index == 0;
        let mut parsed = parse_legacy_resource_list(&list_doc, "", version, preferred)?;
        resources.append(&mut parsed);
        api_versions.push(api_version_string("", version));
    }
    Ok(())
}

async fn fetch_legacy_groups(
    client: &KubeClient,
    apis_doc: &DynDoc,
    resources: &mut Vec<ApiResource>,
    api_versions: &mut Vec<String>,
) -> Result<(), DiscoveryError> {
    let root = apis_doc.root();
    let Some(groups_id) = apis_doc.get_field(root, "groups") else {
        return Ok(());
    };
    let groups = apis_doc.array(groups_id).ok_or_else(|| {
        err_cold(
            DiscoveryErrorKind::Decode,
            "APIGroupList `groups` is not an array",
        )
    })?;
    for &group_item in groups {
        let Some(group) = field_str(apis_doc, group_item, "name") else {
            continue;
        };
        if group.is_empty() {
            continue;
        }
        let group_versions = legacy_group_versions(apis_doc, group_item, group);
        for (version, preferred) in group_versions {
            let path = group_version_path(group, &version);
            let list_doc = fetch_legacy_child(client, &path).await?;
            let mut parsed = parse_legacy_resource_list(&list_doc, group, &version, preferred)?;
            resources.append(&mut parsed);
            api_versions.push(api_version_string(group, &version));
        }
    }
    Ok(())
}

fn legacy_group_versions(doc: &DynDoc, group_item: NodeId, group: &str) -> Vec<(String, bool)> {
    let mut versions: Vec<String> = Vec::new();
    if let Some(versions_id) = doc.get_field(group_item, "versions") {
        if let Some(items) = doc.array(versions_id) {
            for &item in items {
                if let Some(version) = legacy_version_of(doc, item, group) {
                    if !version.is_empty() && !versions.contains(&version) {
                        versions.push(version);
                    }
                }
            }
        }
    }
    let preferred = doc
        .get_field(group_item, "preferredVersion")
        .and_then(|item| legacy_version_of(doc, item, group));
    if let Some(preferred) = preferred.as_deref() {
        if !versions.iter().any(|version| version == preferred) {
            versions.push(preferred.to_owned());
        }
    }
    versions
        .into_iter()
        .enumerate()
        .map(|(index, version)| {
            let is_preferred = preferred
                .as_deref()
                .map_or(index == 0, |marked| version == marked);
            (version, is_preferred)
        })
        .collect()
}

fn legacy_version_of(doc: &DynDoc, item: NodeId, group: &str) -> Option<String> {
    if let Some(version) = field_str(doc, item, "version").filter(|value| !value.is_empty()) {
        return Some(version.to_owned());
    }
    let group_version = field_str(doc, item, "groupVersion")?;
    if group.is_empty() {
        return Some(group_version.to_owned());
    }
    let (_, version) = group_version.split_once('/')?;
    (!version.is_empty()).then(|| version.to_owned())
}

fn parse_legacy_resource_list(
    doc: &DynDoc,
    group: &str,
    version: &str,
    preferred: bool,
) -> Result<Vec<ApiResource>, DiscoveryError> {
    let root = doc.root();
    let Some(resources_id) = doc.get_field(root, "resources") else {
        return Ok(Vec::new());
    };
    let items = doc.array(resources_id).ok_or_else(|| {
        err_cold(
            DiscoveryErrorKind::Decode,
            "APIResourceList `resources` is not an array",
        )
    })?;
    let mut parsed: Vec<ApiResource> = Vec::new();
    let mut subresources: Vec<(String, String)> = Vec::new();
    for &item in items {
        let Some(name) = field_str(doc, item, "name") else {
            continue;
        };
        if let Some((parent, subresource)) = name.split_once('/') {
            if !parent.is_empty() && !subresource.is_empty() {
                subresources.push((parent.to_owned(), subresource.to_owned()));
            }
            continue;
        }
        if name.is_empty() {
            continue;
        }
        let kind = field_str(doc, item, "kind").unwrap_or("").to_owned();
        let singular_name = field_str(doc, item, "singularName")
            .filter(|value| !value.is_empty())
            .map_or_else(|| derive_singular(name, &kind), str::to_owned);
        let scope = parse_scope(doc, item, false);
        parsed.push(ApiResource {
            group: group.to_owned(),
            version: version.to_owned(),
            resource: name.to_owned(),
            singular_name,
            kind,
            scope,
            short_names: string_array(doc, item, "shortNames"),
            categories: string_array(doc, item, "categories"),
            verbs: string_array(doc, item, "verbs"),
            subresources: Vec::new(),
            preferred,
        });
    }
    for (parent, subresource) in subresources {
        if let Some(resource) = parsed
            .iter_mut()
            .find(|resource| resource.resource == parent)
        {
            if !resource.subresources.contains(&subresource) {
                resource.subresources.push(subresource);
            }
        }
    }
    Ok(parsed)
}

fn api_version_string(group: &str, version: &str) -> String {
    if group.is_empty() {
        version.to_owned()
    } else {
        format!("{group}/{version}")
    }
}

fn normalize_versions(mut versions: Vec<String>) -> Vec<String> {
    versions.retain(|version| !version.is_empty());
    versions.sort();
    versions.dedup();
    versions
}
