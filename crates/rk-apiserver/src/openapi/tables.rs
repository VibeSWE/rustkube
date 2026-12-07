//! The generated `xtask apigen` descriptor tables of every served group, with
//! the Go package each was generated from (OpenAPI definition names are the
//! reversed Go import path: `k8s.io/api/core/v1.Pod` →
//! `io.k8s.api.core.v1.Pod`).

use rk_api_meta::schema::{
    FieldDesc, KindEntry, MessageDesc, MsgId, NameRef, Schema, SmpMeta, name_list, smp_lookup,
};

/// One generated group's tables.
#[derive(Debug)]
pub(crate) struct SchemaGroup {
    /// API group (`""` = core, `meta.k8s.io` = apimachinery meta/v1).
    pub group: &'static str,
    /// API version.
    pub version: &'static str,
    /// OpenAPI definition-name prefix (reversed Go package path).
    pub package: &'static str,
    base: MsgId,
    messages: &'static [MessageDesc],
    names: &'static [u8],
    fields: &'static [FieldDesc],
    proto_order: &'static [u8],
    tag_lut: &'static [u8],
    smp: &'static [SmpMeta],
    kinds: &'static [KindEntry],
    name_lists: &'static [NameRef],
}

macro_rules! schema_group {
    ($package:literal, $($m:ident)::+) => {
        SchemaGroup {
            group: $($m)::+::GROUP,
            version: $($m)::+::VERSION,
            package: $package,
            base: $($m)::+::MSG_BASE,
            messages: &$($m)::+::MESSAGES,
            names: &$($m)::+::NAMES,
            fields: &$($m)::+::FIELDS,
            proto_order: &$($m)::+::PROTO_ORDER,
            tag_lut: &$($m)::+::TAG_LUT,
            smp: &$($m)::+::SMP,
            kinds: &$($m)::+::KINDS,
            name_lists: &$($m)::+::NAME_LISTS,
        }
    };
}

/// Every generated group linked into `rk-apiserver`.
pub(crate) static GROUPS: [SchemaGroup; 23] = [
    schema_group!(
        "io.k8s.apimachinery.pkg.apis.meta.v1",
        rk_api_meta::generated::meta_v1
    ),
    schema_group!("io.k8s.api.core.v1", rk_api_core::generated::core_v1),
    schema_group!("io.k8s.api.apps.v1", rk_api_apps::generated::apps_v1),
    schema_group!(
        "io.k8s.api.authentication.v1",
        rk_api_authentication::generated::authentication_v1
    ),
    schema_group!(
        "io.k8s.api.authorization.v1",
        rk_api_authorization::generated::authorization_v1
    ),
    schema_group!(
        "io.k8s.api.autoscaling.v1",
        rk_api_autoscaling::generated::autoscaling_v1
    ),
    schema_group!(
        "io.k8s.api.autoscaling.v2",
        rk_api_autoscaling::generated::autoscaling_v2
    ),
    schema_group!(
        "io.k8s.api.admissionregistration.v1",
        rk_api_admissionregistration::generated::admissionregistration_v1
    ),
    schema_group!(
        "io.k8s.api.certificates.v1",
        rk_api_certificates::generated::certificates_v1
    ),
    schema_group!(
        "io.k8s.api.coordination.v1",
        rk_api_coordination::generated::coordination_v1
    ),
    schema_group!(
        "io.k8s.api.discovery.v1",
        rk_api_discovery::generated::discovery_v1
    ),
    schema_group!("io.k8s.api.events.v1", rk_api_events::generated::events_v1),
    schema_group!(
        "io.k8s.api.flowcontrol.v1",
        rk_api_flowcontrol::generated::flowcontrol_v1
    ),
    schema_group!(
        "io.k8s.api.networking.v1",
        rk_api_networking::generated::networking_v1
    ),
    schema_group!("io.k8s.api.policy.v1", rk_api_policy::generated::policy_v1),
    schema_group!("io.k8s.api.rbac.v1", rk_api_rbac::generated::rbac_v1),
    schema_group!(
        "io.k8s.api.scheduling.v1",
        rk_api_scheduling::generated::scheduling_v1
    ),
    schema_group!("io.k8s.api.batch.v1", rk_api_batch::generated::batch_v1),
    schema_group!(
        "io.k8s.api.storage.v1",
        rk_api_storage::generated::storage_v1
    ),
    schema_group!("io.k8s.api.node.v1", rk_api_node::generated::node_v1),
    schema_group!(
        "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1",
        rk_api_apiextensions::generated::apiextensions_v1
    ),
    schema_group!(
        "io.k8s.kube-aggregator.pkg.apis.apiregistration.v1",
        rk_api_apiregistration::generated::apiregistration_v1
    ),
    schema_group!(
        "io.k8s.api.storagemigration.v1",
        rk_api_storagemigration::generated::storagemigration_v1
    ),
];

impl SchemaGroup {
    fn contains(&self, id: MsgId) -> bool {
        id.checked_sub(self.base)
            .is_some_and(|l| usize::from(l) < self.messages.len())
    }

    /// The [`Schema`] of `id` (a message of this group).
    pub(crate) fn schema(&self, id: MsgId) -> Option<Schema> {
        Schema::from_tables(
            id,
            self.base,
            self.messages,
            self.names,
            self.fields,
            self.proto_order,
            self.tag_lut,
        )
    }

    /// Resolves a name of this group.
    pub(crate) fn name(&self, r: NameRef) -> Option<&'static str> {
        r.resolve(self.names)
    }

    /// SMP / list / map metadata of field `field` of `id`.
    pub(crate) fn smp(&self, id: MsgId, field: u8) -> Option<&'static SmpMeta> {
        smp_lookup(self.smp, id, field)
    }

    /// `+listMapKey`s of `m`.
    pub(crate) fn list_map_keys(&self, m: &SmpMeta) -> impl Iterator<Item = &'static str> {
        name_list(self.name_lists, self.names, m.keys_off, m.n_keys)
    }

    /// Every served kind of this group.
    #[cfg(test)]
    pub(crate) const fn kinds(&self) -> &'static [KindEntry] {
        self.kinds
    }

    /// The served kind whose plural is `plural`.
    pub(crate) fn kind_by_plural(&self, plural: &str) -> Option<&'static KindEntry> {
        self.kinds
            .iter()
            .find(|k| self.name(k.plural) == Some(plural))
    }

    /// Discovery categories of a served kind.
    pub(crate) fn categories(&self, k: &KindEntry) -> impl Iterator<Item = &'static str> {
        name_list(
            self.name_lists,
            self.names,
            k.categories_off,
            k.n_categories,
        )
    }

    /// The message named `name` (Go type name) in this group.
    pub(crate) fn message_by_name(&self, name: &str) -> Option<MsgId> {
        let n = u16::try_from(self.messages.len()).ok()?;
        (0..n)
            .map(|i| self.base + i)
            .find(|&id| self.schema(id).is_some_and(|s| s.name == name))
    }

    /// Whether `MSG_*` flag `flag` is set on message `id`.
    pub(crate) fn message_flag(&self, id: MsgId, flag: u8) -> bool {
        id.checked_sub(self.base)
            .and_then(|l| self.messages.get(usize::from(l)))
            .is_some_and(|m| m.flags & flag != 0)
    }
}

/// The group owning message `id`.
pub(crate) fn group_of(id: MsgId) -> Option<&'static SchemaGroup> {
    GROUPS.iter().find(|g| g.contains(id))
}

/// The generated group of API `group/version`.
pub(crate) fn group_version(group: &str, version: &str) -> Option<&'static SchemaGroup> {
    GROUPS
        .iter()
        .find(|g| g.group == group && g.version == version)
}

/// The message implementing `group/version` `kind`.
pub(crate) fn message_for_kind(group: &str, version: &str, kind: &str) -> Option<MsgId> {
    group_version(group, version)?.message_by_name(kind)
}

/// The OpenAPI definition name of message `id`.
pub(crate) fn definition_name(id: MsgId) -> Option<String> {
    let g = group_of(id)?;
    let s = g.schema(id)?;
    let mut n = String::with_capacity(g.package.len() + s.name.len() + 1);
    n.push_str(g.package);
    n.push('.');
    n.push_str(s.name);
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_resolve() {
        assert_eq!(
            definition_name(rk_api_core::Pod::MSG).as_deref(),
            Some("io.k8s.api.core.v1.Pod")
        );
        assert_eq!(
            definition_name(rk_api_meta::ObjectMeta::MSG).as_deref(),
            Some("io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta")
        );
        assert_eq!(
            message_for_kind("apps", "v1", "Deployment"),
            Some(rk_api_apps::Deployment::MSG)
        );
        let core = group_version("", "v1").unwrap();
        let pods = core.kind_by_plural("pods").unwrap();
        assert_eq!(core.categories(pods).collect::<Vec<_>>(), ["all"]);
    }
}
