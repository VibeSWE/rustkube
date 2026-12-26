//! `resource.k8s.io/v1beta2` kinds: the `v1` objects under another
//! `apiVersion`.
//!
//! Upstream generates the `v1beta2` types, defaults and conversions as a copy
//! of `v1` (`staging/src/k8s.io/api/resource/v1beta2/types.go`): same fields,
//! protobuf tags, merge keys and defaults, and every storage strategy runs on
//! the one internal type. Each kind here is therefore a transparent wrapper
//! around its `v1` struct (`schemas_are_identical` holds the premise), with
//! the `v1` strategy, so the two versions cannot drift apart. Only the
//! `apiVersion`, the deprecation warning and the registry row
//! ([`registry::DEVICETAINTRULES_V1BETA2`]) differ. The object is stored as
//! `v1`.

use rk_api_meta::schema::{
    FieldVisitor, FieldVisitorMut, Gvk, MsgId, Schema, Value, ValueVisitor, ValueVisitorMut,
};

use super::*;

const VERSION: &str = "v1beta2";

macro_rules! message_value {
    ($ty:ty) => {
        impl Value for $ty {
            #[inline]
            fn accept<V: ValueVisitor>(&self, v: &mut V) {
                v.message(self);
            }

            #[inline]
            fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
                v.message(self);
            }
        }
    };
}

macro_rules! v1beta2_kind {
    (
        $ty:ident($v1:ident), $list:ident($v1_list:ty), $def:ident, $kind:literal,
        warning = $warning:expr, table = $table:path
    ) => {
        #[doc = concat!("`resource.k8s.io/v1beta2` `", $kind, "`.")]
        #[derive(Clone, Debug, Default, PartialEq)]
        pub struct $ty(pub $v1);

        impl core::borrow::Borrow<$v1> for $ty {
            fn borrow(&self) -> &$v1 {
                &self.0
            }
        }

        message_value!($ty);

        impl Message for $ty {
            const MSG: MsgId = <$v1 as Message>::MSG;
            const FIELD_COUNT: u8 = <$v1 as Message>::FIELD_COUNT;
            const GVK: Option<Gvk> = Some(Gvk::new(rk_api_resource::GROUP, VERSION, $kind));

            #[inline]
            fn schema() -> Option<Schema> {
                <$v1 as Message>::schema()
            }

            #[inline]
            fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
                self.0.visit_field(idx, v)
            }

            #[inline]
            fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
                self.0.visit_field_mut(idx, v)
            }
        }

        #[doc = concat!("`resource.k8s.io/v1beta2` `", $kind, "List`.")]
        #[derive(Clone, Debug, Default, PartialEq)]
        pub struct $list {
            /// `apiVersion` / `kind`.
            pub type_meta: TypeMeta,
            /// `metadata`.
            pub metadata: ListMeta,
            /// `items`.
            pub items: Option<Vec<$ty>>,
        }

        message_value!($list);

        impl Message for $list {
            const MSG: MsgId = <$v1_list as Message>::MSG;
            const FIELD_COUNT: u8 = 3;
            const GVK: Option<Gvk> = Some(Gvk::new(
                rk_api_resource::GROUP,
                VERSION,
                concat!($kind, "List"),
            ));

            #[inline]
            fn schema() -> Option<Schema> {
                <$v1_list as Message>::schema()
            }

            fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
                match idx {
                    0 => v.field(0, &self.type_meta),
                    1 => v.field(1, &self.metadata),
                    2 => v.field(2, &self.items),
                    _ => return false,
                }
                true
            }

            fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
                match idx {
                    0 => v.field(0, &mut self.type_meta),
                    1 => v.field(1, &mut self.metadata),
                    2 => v.field(2, &mut self.items),
                    _ => return false,
                }
                true
            }
        }

        const _: () = assert!(<$v1_list as Message>::FIELD_COUNT == 3);

        impl ApiKind for $ty {
            const DEF: &'static ResourceDef = &registry::$def;
            type List = $list;

            #[inline]
            fn meta(&self) -> &ObjectMeta {
                &self.0.metadata
            }

            #[inline]
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }

            #[inline]
            fn type_meta_mut(&mut self) -> &mut TypeMeta {
                &mut self.0.type_meta
            }

            fn new_list(metadata: ListMeta, items: Vec<Self>) -> Self::List {
                $list {
                    type_meta: TypeMeta::new(Self::DEF.api_version(), concat!($kind, "List")),
                    metadata,
                    items: Some(items),
                }
            }

            // The stored envelope names `v1`: neither shortcut may hand it
            // out as `v1beta2`.
            const METADATA_ONLY_PROTO_DECODE: bool = false;
            const RAW_PROTO_PASSTHROUGH: bool = false;

            fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
                self.0.stamp_type_meta();
                let encoded = self.0.encode_for_storage(out);
                self.stamp_type_meta();
                encoded
            }

            fn decode_from_storage(
                raw: &[u8],
                opts: &rk_wire::DecodeOptions,
            ) -> Result<Self, WireError> {
                let mut obj = Self(<$v1 as ApiKind>::decode_from_storage(raw, opts)?);
                obj.stamp_type_meta();
                Ok(obj)
            }

            const DEPRECATION_WARNING: Option<&'static str> = $warning;

            fn table(
                items: &[Self],
                list: Option<&ListMeta>,
                opts: &TableOptions,
            ) -> Result<Table, WireError> {
                $table(items, list, opts)
            }

            // The `v1` strategy.
            const MAIN_RESET: Option<&'static [&'static [&'static str]]> =
                <$v1 as ApiKind>::MAIN_RESET;
            const STATUS_RESET: Option<&'static [&'static [&'static str]]> =
                <$v1 as ApiKind>::STATUS_RESET;
            const DECLARATIVE_VALIDATION: bool = <$v1 as ApiKind>::DECLARATIVE_VALIDATION;
            const GC_POLICY: GarbageCollectionPolicy = <$v1 as ApiKind>::GC_POLICY;
            const NOOP_NAME_GENERATOR: bool = <$v1 as ApiKind>::NOOP_NAME_GENERATOR;

            fn apply_defaults(&mut self) {
                self.0.apply_defaults();
            }

            fn default_incoming(&mut self, now: rk_api_meta::Time) {
                self.0.default_incoming(now);
            }

            fn convert_incoming(&mut self) {
                self.0.convert_incoming();
            }

            fn check_incoming(&self) -> Result<(), String> {
                self.0.check_incoming()
            }

            fn normalize_stored(&mut self) {
                self.0.normalize_stored();
            }

            fn meta_for_validation(&self) -> Cow<'_, ObjectMeta> {
                self.0.meta_for_validation()
            }

            fn prepare_for_create(&mut self) {
                self.0.prepare_for_create();
            }

            fn prepare_named(&mut self, renamed_from: Option<&str>) {
                self.0.prepare_named(renamed_from);
            }

            fn stamp_create_time(&mut self, now: rk_api_meta::Time) {
                self.0.stamp_create_time(now);
            }

            fn prepare_for_update(&mut self, old: &Self) {
                self.0.prepare_for_update(&old.0);
            }

            fn stamp_update_time(&mut self, old: &Self, now: rk_api_meta::Time) {
                self.0.stamp_update_time(&old.0, now);
            }

            fn spec_eq(&self, old: &Self) -> bool {
                self.0.spec_eq(&old.0)
            }

            fn validate(&self) -> ErrorList {
                self.0.validate()
            }

            fn validate_update(&self, old: &Self) -> ErrorList {
                self.0.validate_update(&old.0)
            }

            fn warnings_on_create(&self) -> Vec<String> {
                self.0.warnings_on_create()
            }

            fn warnings_on_update(&self, old: &Self) -> Vec<String> {
                self.0.warnings_on_update(&old.0)
            }

            fn adopt_status(&mut self, new: &Self) {
                self.0.adopt_status(&new.0);
            }

            fn adopt_status_at(&mut self, new: &Self, now: rk_api_meta::Time) {
                self.0.adopt_status_at(&new.0, now);
            }

            fn stamp_status_update_time(&mut self, old: &Self, now: rk_api_meta::Time) {
                self.0.stamp_status_update_time(&old.0, now);
            }

            fn finish_status_update(&mut self, old: &Self) {
                self.0.finish_status_update(&old.0);
            }

            fn validate_status_update(&self, old: &Self) -> ErrorList {
                self.0.validate_status_update(&old.0)
            }

            fn deletable_on_update(&self) -> bool {
                self.0.deletable_on_update()
            }

            fn delete_forbidden(&self) -> Option<String> {
                self.0.delete_forbidden()
            }

            fn dra(&self) -> Option<crate::dra::DraObject<'_>> {
                self.0.dra()
            }

            fn convert_field_label(label: &str) -> Option<&'static str> {
                <$v1 as ApiKind>::convert_field_label(label)
            }

            fn field(&self, label: &str) -> Option<Cow<'_, str>> {
                self.0.field(label)
            }

            fn to_admission(&self) -> AdmissionObject {
                self.0.to_admission()
            }

            fn adopt_admission(&mut self, obj: AdmissionObject) {
                self.0.adopt_admission(obj);
            }
        }
    };
}

/// The metadata-only columns of `default_table!`.
fn plain_table<K: ApiKind>(
    items: &[K],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    match (list, items) {
        (None, [one]) => rk_wire::default_table_for_object(one, opts),
        (list, items) => {
            rk_wire::default_table_for_list(items, list.unwrap_or(&ListMeta::default()), opts)
        }
    }
}

// `zz_generated.prerelease-lifecycle.go`: introduced in 1.33, deprecated in
// 1.36, removed in 1.39 (no replacement is named). `DeviceTaintRule` came to
// `v1beta2` later and is not deprecated yet in 1.38.
macro_rules! deprecated {
    ($kind:literal) => {
        Some(concat!(
            "resource.k8s.io/v1beta2 ",
            $kind,
            " is deprecated in v1.36+, unavailable in v1.39+"
        ))
    };
}

v1beta2_kind!(
    DeviceClassV1Beta2(DeviceClass),
    DeviceClassListV1Beta2(rk_api_resource::DeviceClassList),
    DEVICECLASSES_V1BETA2,
    "DeviceClass",
    warning = deprecated!("DeviceClass"),
    table = plain_table
);
v1beta2_kind!(
    ResourceClaimV1Beta2(ResourceClaim),
    ResourceClaimListV1Beta2(rk_api_resource::ResourceClaimList),
    RESOURCECLAIMS_V1BETA2,
    "ResourceClaim",
    warning = deprecated!("ResourceClaim"),
    table = crate::table::resource_claim
);
v1beta2_kind!(
    ResourceClaimTemplateV1Beta2(ResourceClaimTemplate),
    ResourceClaimTemplateListV1Beta2(rk_api_resource::ResourceClaimTemplateList),
    RESOURCECLAIMTEMPLATES_V1BETA2,
    "ResourceClaimTemplate",
    warning = deprecated!("ResourceClaimTemplate"),
    table = plain_table
);
v1beta2_kind!(
    ResourceSliceV1Beta2(ResourceSlice),
    ResourceSliceListV1Beta2(rk_api_resource::ResourceSliceList),
    RESOURCESLICES_V1BETA2,
    "ResourceSlice",
    warning = deprecated!("ResourceSlice"),
    table = plain_table
);
v1beta2_kind!(
    DeviceTaintRuleV1Beta2(DeviceTaintRule),
    DeviceTaintRuleListV1Beta2(rk_api_resource::DeviceTaintRuleList),
    DEVICETAINTRULES_V1BETA2,
    "DeviceTaintRule",
    warning = None,
    table = crate::table::device_taint_rule
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rk_api_resource::{resource_v1, resource_v1beta2};

    /// Local index of a message of the group itself, or the global id of
    /// another group's.
    fn local(id: MsgId, base: MsgId) -> Result<MsgId, MsgId> {
        id.checked_sub(base)
            .filter(|n| *n < resource_v1::MSG_COUNT)
            .ok_or(id)
    }

    /// The premise of the wrappers: a `v1beta2` payload decodes, merges and
    /// defaults through the `v1` descriptors, so the generated tables of the
    /// two versions must agree on every message, field, tag, merge key and
    /// default.
    #[test]
    fn schemas_are_identical() {
        assert_eq!(resource_v1::MSG_COUNT, resource_v1beta2::MSG_COUNT);
        assert_eq!(resource_v1::PROTO_ORDER, resource_v1beta2::PROTO_ORDER);
        assert_eq!(resource_v1::TAG_LUT, resource_v1beta2::TAG_LUT);
        let base = (resource_v1::MSG_BASE, resource_v1beta2::MSG_BASE);
        for i in 0..resource_v1::MSG_COUNT {
            let x = resource_v1::schema(base.0 + i).unwrap();
            let y = resource_v1beta2::schema(base.1 + i).unwrap();
            assert_eq!(x.name, y.name);
            assert_eq!(x.flags, y.flags, "{}", x.name);
            assert_eq!(x.fields.len(), y.fields.len(), "{}", x.name);
            for (f, (p, q)) in x.fields.iter().zip(y.fields).enumerate() {
                let at = format!("{}.{}", x.name, x.json_name(f).unwrap());
                assert_eq!(x.json_name(f), y.json_name(f), "{at}");
                assert_eq!(
                    (p.tag, p.kind(), p.shape(), p.flags),
                    (q.tag, q.kind(), q.shape(), q.flags),
                    "{at}"
                );
                assert_eq!(local(p.msg, base.0), local(q.msg, base.1), "{at}");
            }
        }
        assert_eq!(resource_v1::SMP.len(), resource_v1beta2::SMP.len());
        for (p, q) in resource_v1::SMP.iter().zip(&resource_v1beta2::SMP) {
            assert_eq!(
                (local(p.msg, base.0), p.field, p.strategy, p.list_type),
                (local(q.msg, base.1), q.field, q.strategy, q.list_type)
            );
            assert_eq!(
                resource_v1::name(p.merge_key),
                resource_v1beta2::name(q.merge_key)
            );
        }
        assert_eq!(
            resource_v1::DEFAULTS.len(),
            resource_v1beta2::DEFAULTS.len()
        );
        for (p, q) in resource_v1::DEFAULTS
            .iter()
            .zip(&resource_v1beta2::DEFAULTS)
        {
            assert_eq!(
                (local(p.msg, base.0), local(p.root, base.0), p.field, p.op),
                (local(q.msg, base.1), local(q.root, base.1), q.field, q.op)
            );
            for (a, b) in [(p.value, q.value), (p.rule, q.rule), (p.gate, q.gate)] {
                assert_eq!(resource_v1::name(a), resource_v1beta2::name(b));
            }
        }
    }

    #[test]
    fn stored_as_v1_and_read_back_as_v1beta2() {
        let mut claim = ResourceClaimV1Beta2::default();
        claim.0.metadata.name = "c".to_owned();
        claim.stamp_type_meta();
        let mut raw = Vec::new();
        claim.encode_for_storage(&mut raw).unwrap();
        assert_eq!(claim.0.type_meta.api_version, "resource.k8s.io/v1beta2");

        let opts = rk_wire::DecodeOptions::default();
        let v1 = ResourceClaim::decode_from_storage(&raw, &opts).unwrap();
        assert_eq!(v1.metadata.name, "c");
        let back = ResourceClaimV1Beta2::decode_from_storage(&raw, &opts).unwrap();
        assert_eq!(back, claim);
    }
}
