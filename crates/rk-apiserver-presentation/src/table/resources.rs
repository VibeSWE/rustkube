//! Resource allocation and storage migration table printers.
use super::dispatch;
use rk_api_meta::{ListMeta, Table};
use rk_api_resource::{ResourceClaimTemplate, ResourceSlice};
use rk_api_storagemigration::StorageVersionMigration;
use rk_wire::table::{AGE, Column, NAME, col};
use rk_wire::{TableOptions, WireError};

const SLICE: &[Column] = &[
    NAME,
    col(
        "Node",
        "string",
        "nodeName identifies the node which provides the resources in this pool. A field selector can be used to list only ResourceSlice objects belonging to a certain node.\n\nThis field can be used to limit access from nodes to ResourceSlices with the same node name. It also indicates to autoscalers that adding new nodes of the same type as some old node might also make new resources available.\n\nExactly one of NodeName, NodeSelector, AllNodes, and PerDeviceNodeSelection must be set. This field is immutable.",
    ),
    col(
        "Driver",
        "string",
        "driver identifies the DRA driver providing the capacity information. A field selector can be used to list only ResourceSlice objects with a certain driver name.\n\nMust be a DNS subdomain and should end with a DNS domain owned by the vendor of the driver. It should use only lower case characters. This field is immutable.",
    ),
    col(
        "Pool",
        "string",
        "name is used to identify the pool. For node-local devices, this is often the node name, but this is not required. A field selector can be used to list only ResourceSlice objects belonging to a certain pool.\n\nIt must not be longer than 253 characters and must consist of one or more DNS sub-domains separated by slashes. This field is immutable.",
    ),
    AGE,
];

/// Server-side table for a resource slice. An absent node prints as an empty cell.
pub fn resource_slice(
    items: &[ResourceSlice],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, SLICE, opts, |slice, now, row| {
        row.push_str(&slice.metadata.name);
        row.push_str(slice.spec.node_name.as_deref().unwrap_or_default());
        row.push_str(&slice.spec.driver);
        row.push_str(&slice.spec.pool.name);
        row.push_age(&slice.metadata.creation_timestamp, now);
    })
}

/// Resource claim templates show the relative age of the template.
pub fn resource_claim_template(
    items: &[ResourceClaimTemplate],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, &[NAME, AGE], opts, |template, now, row| {
        row.push_str(&template.metadata.name);
        row.push_age(&template.metadata.creation_timestamp, now);
    })
}

const MIGRATION: &[Column] = &[
    // Upstream omits format=name on the first column for this resource.
    Column { format: "", ..NAME },
    col("Resource", "string", "GroupResource to migrate"),
    col("Status", "string", "Status of the migration"),
];

/// Kubernetes printStorageVersionMigration uses the last recognized true condition.
pub fn storage_version_migration(
    items: &[StorageVersionMigration],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, MIGRATION, opts, |migration, _, row| {
        row.push_str(&migration.metadata.name);
        let gr = &migration.spec.resource;
        if gr.group.is_empty() {
            row.push_str(&gr.resource);
        } else {
            row.push_formatted(format_args!("{}.{}", gr.resource, gr.group));
        }
        let status = migration.status.conditions.iter().rev().find(|c| {
            c.status == "True" && matches!(c.type_.as_str(), "Running" | "Failed" | "Succeeded")
        });
        row.push_str(status.map_or("Unknown", |c| c.type_.as_str()));
    })
}
