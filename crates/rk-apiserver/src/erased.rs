//! Type-erased [`ApiKind`] dispatch for [`crate::pipeline`] and [`crate::rest`].
//!
//! `ApiPipeline<S>` serves 64 built-in Kubernetes kinds. Monomorphizing every
//! async pipeline verb (`create`, `update`, `delete`, `delete_collection`,
//! `list`, `watch`) and every REST handler across all 64 kinds duplicates ~15
//! MiB of identical state machines and async drop glue in the final binary.
//!
//! This module provides:
//! * [`DynApiObj`] + [`ErasedObj`]: a single boxed object with dynamic dispatch
//!   for unary [`ApiKind`] operations (16-byte stack footprint, keeping async
//!   request futures tiny).
//! * [`ErasedVec`]: a type-erased contiguous `Vec<K>` (zero per-item heap
//!   allocation on `LIST` and `DELETECOLLECTION`).
//! * [`KindOps`]: a `'static` table of metadata constants and plain function
//!   pointers for static / two-object / list [`ApiKind`] operations, obtained
//!   via [`kind_ops`] (`ResourceId`) or [`kind_ops_of`] (`K: ApiKind`).

use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::fmt;
use std::ops::{Deref, DerefMut};

use rk_admission::AdmissionObject;
use rk_api_meta::schema::MsgId;
use rk_api_meta::validation::ErrorList;
use rk_api_meta::{ListMeta, ObjectMeta, Table, Time, TypeMeta};
use rk_client_api::Identity;
use rk_store_api::KvEntry;
use rk_wire::{DecodeOptions, MetaVersion, ScratchBuf, TableOptions, WireError, WireFormat};

use crate::alloc::ClusterIpFamilies;
use crate::error::{ApiResult, gr};
use crate::kind::{
    AdmissionParamObject, ApiKind, GarbageCollectionPolicy, LifecycleDelete, RbacObject, ScaleView,
};
use crate::pipeline::{UpdateMode, clear_type_meta, decode_stored};
use crate::registry::{ResourceDef, ResourceId};
use crate::rest::{RawItem, encode_msg, encode_partial_list};
use crate::selector::Selectors;

/// Object-safe unary operations of any served [`ApiKind`].
pub(crate) trait DynApiObj: Any + Send + Sync + fmt::Debug {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync>;
    fn clone_boxed(&self) -> ErasedObj;

    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    fn type_meta_mut(&mut self) -> &mut TypeMeta;
    fn stamp_type_meta(&mut self);

    fn apply_defaults(&mut self);
    fn prepare_for_create(&mut self);
    fn prepare_named(&mut self, renamed_from: Option<&str>);
    fn stamp_create_time(&mut self, now: Time);
    fn normalize_stored(&mut self);
    fn meta_for_validation(&self) -> Cow<'_, ObjectMeta>;
    fn convert_incoming(&mut self);
    fn default_incoming(&mut self, now: Time);
    fn check_incoming(&self) -> Result<(), String>;
    fn deletable_on_update(&self) -> bool;
    fn validate(&self) -> ErrorList;
    fn warnings_on_create(&self) -> Vec<String>;
    fn stamp_requester(&mut self, identity: &Identity);
    fn create_signer_permission(&self) -> Option<(&'static str, &str)>;
    fn lifecycle_delete(&self) -> LifecycleDelete;
    fn start_terminating(&mut self, now: Time);
    fn rbac(&self) -> Option<RbacObject<'_>>;
    fn dra(&self) -> Option<crate::dra::DraObject<'_>>;
    fn admission_param(&self) -> Option<AdmissionParamObject<'_>>;
    fn service(&self) -> Option<&rk_api_core::Service>;
    fn service_mut(&mut self) -> Option<&mut rk_api_core::Service>;
    fn delete_forbidden(&self) -> Option<String>;
    fn graceful_delete_seconds(&self, requested: Option<i64>) -> Option<i64>;
    fn scale(&self) -> Option<ScaleView>;
    fn set_replicas(&mut self, replicas: i32) -> bool;
    fn to_admission(&self) -> AdmissionObject;
    fn adopt_admission(&mut self, obj: AdmissionObject);
    fn resource_quota(&self) -> Option<&rk_api_core::ResourceQuota>;
    fn resource_quota_mut(&mut self) -> Option<&mut rk_api_core::ResourceQuota>;

    fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError>;
    fn encode_wire(
        &self,
        format: WireFormat,
        pretty: bool,
        out: &mut Vec<u8>,
        tmp: &mut ScratchBuf,
    ) -> Result<(), WireError>;
    fn encode_json(&self, out: &mut Vec<u8>) -> Result<(), WireError>;
    fn encode_protobuf_body_len(&self) -> Result<usize, WireError>;
    fn encode_protobuf_body_with_len(
        &self,
        body_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError>;
    fn encode_partial_json(&self, version: MetaVersion, out: &mut Vec<u8>)
    -> Result<(), WireError>;
    fn encode_partial_protobuf(
        &self,
        version: MetaVersion,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError>;
    fn table_one(&self, opts: &TableOptions) -> Result<Table, WireError>;
    fn table_bookmark(&self, list_meta: &ListMeta, opts: &TableOptions)
    -> Result<Table, WireError>;
    fn field(&self, name: &str) -> Option<Cow<'_, str>>;
}

impl<K: ApiKind> DynApiObj for K {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }

    fn clone_boxed(&self) -> ErasedObj {
        ErasedObj(Box::new(self.clone()))
    }

    fn meta(&self) -> &ObjectMeta {
        ApiKind::meta(self)
    }

    fn meta_mut(&mut self) -> &mut ObjectMeta {
        ApiKind::meta_mut(self)
    }

    fn type_meta_mut(&mut self) -> &mut TypeMeta {
        ApiKind::type_meta_mut(self)
    }

    fn stamp_type_meta(&mut self) {
        ApiKind::stamp_type_meta(self);
    }

    fn apply_defaults(&mut self) {
        ApiKind::apply_defaults(self);
    }

    fn prepare_for_create(&mut self) {
        ApiKind::prepare_for_create(self);
    }

    fn prepare_named(&mut self, renamed_from: Option<&str>) {
        ApiKind::prepare_named(self, renamed_from);
    }

    fn stamp_create_time(&mut self, now: Time) {
        ApiKind::stamp_create_time(self, now);
    }

    fn normalize_stored(&mut self) {
        ApiKind::normalize_stored(self);
    }

    fn meta_for_validation(&self) -> Cow<'_, ObjectMeta> {
        ApiKind::meta_for_validation(self)
    }

    fn convert_incoming(&mut self) {
        ApiKind::convert_incoming(self);
    }

    fn default_incoming(&mut self, now: Time) {
        ApiKind::default_incoming(self, now);
    }

    fn check_incoming(&self) -> Result<(), String> {
        ApiKind::check_incoming(self)
    }

    fn deletable_on_update(&self) -> bool {
        ApiKind::deletable_on_update(self)
    }

    fn validate(&self) -> ErrorList {
        ApiKind::validate(self)
    }

    fn warnings_on_create(&self) -> Vec<String> {
        ApiKind::warnings_on_create(self)
    }

    fn stamp_requester(&mut self, identity: &Identity) {
        ApiKind::stamp_requester(self, identity);
    }

    fn create_signer_permission(&self) -> Option<(&'static str, &str)> {
        ApiKind::create_signer_permission(self)
    }

    fn lifecycle_delete(&self) -> LifecycleDelete {
        ApiKind::lifecycle_delete(self)
    }

    fn start_terminating(&mut self, now: Time) {
        ApiKind::start_terminating(self, now);
    }

    fn rbac(&self) -> Option<RbacObject<'_>> {
        ApiKind::rbac(self)
    }

    fn dra(&self) -> Option<crate::dra::DraObject<'_>> {
        ApiKind::dra(self)
    }

    fn admission_param(&self) -> Option<AdmissionParamObject<'_>> {
        ApiKind::admission_param(self)
    }

    fn service(&self) -> Option<&rk_api_core::Service> {
        ApiKind::service(self)
    }

    fn service_mut(&mut self) -> Option<&mut rk_api_core::Service> {
        ApiKind::service_mut(self)
    }

    fn delete_forbidden(&self) -> Option<String> {
        ApiKind::delete_forbidden(self)
    }

    fn graceful_delete_seconds(&self, requested: Option<i64>) -> Option<i64> {
        ApiKind::graceful_delete_seconds(self, requested)
    }

    fn scale(&self) -> Option<ScaleView> {
        ApiKind::scale(self)
    }

    fn set_replicas(&mut self, replicas: i32) -> bool {
        ApiKind::set_replicas(self, replicas)
    }

    fn to_admission(&self) -> AdmissionObject {
        ApiKind::to_admission(self)
    }

    fn adopt_admission(&mut self, obj: AdmissionObject) {
        ApiKind::adopt_admission(self, obj);
    }

    fn resource_quota(&self) -> Option<&rk_api_core::ResourceQuota> {
        ApiKind::resource_quota(self)
    }

    fn resource_quota_mut(&mut self) -> Option<&mut rk_api_core::ResourceQuota> {
        ApiKind::resource_quota_mut(self)
    }

    fn encode_for_storage(&mut self, out: &mut Vec<u8>) -> Result<(), WireError> {
        ApiKind::encode_for_storage(self, out)
    }

    fn encode_wire(
        &self,
        format: WireFormat,
        pretty: bool,
        out: &mut Vec<u8>,
        tmp: &mut ScratchBuf,
    ) -> Result<(), WireError> {
        rk_wire::encode(self, format, pretty, out, tmp)
    }

    fn encode_json(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        rk_wire::encode_json(self, out)
    }

    fn encode_protobuf_body_len(&self) -> Result<usize, WireError> {
        rk_wire::encode_protobuf_body_len(self)
    }

    fn encode_protobuf_body_with_len(
        &self,
        body_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        rk_wire::encode_protobuf_body_with_len(self, body_len, out)
    }

    fn encode_partial_json(
        &self,
        version: MetaVersion,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        rk_wire::encode_partial_json(self, version, out)
    }

    fn encode_partial_protobuf(
        &self,
        version: MetaVersion,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        rk_wire::encode_partial_protobuf(self, version, out)
    }

    fn table_one(&self, opts: &TableOptions) -> Result<Table, WireError> {
        K::table(core::slice::from_ref(self), None, opts)
    }

    fn table_bookmark(
        &self,
        list_meta: &ListMeta,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        K::table(core::slice::from_ref(self), Some(list_meta), opts)
    }

    fn field(&self, name: &str) -> Option<Cow<'_, str>> {
        ApiKind::field(self, name)
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::panic)]
fn kind_mismatch(what: &str) -> ! {
    panic!("type-erased {what} kind mismatch")
}

/// Owned type-erased [`ApiKind`] object.
#[derive(Debug)]
pub(crate) struct ErasedObj(Box<dyn DynApiObj>);

impl ErasedObj {
    #[inline]
    pub(crate) fn new<K: ApiKind>(obj: K) -> Self {
        Self(Box::new(obj))
    }

    #[inline]
    pub(crate) fn into_typed<K: ApiKind>(self) -> K {
        match self.0.into_any().downcast::<K>() {
            Ok(b) => *b,
            Err(_) => kind_mismatch("ErasedObj"),
        }
    }

    #[inline]
    pub(crate) fn downcast_ref<K: ApiKind>(&self) -> &K {
        match self.0.as_any().downcast_ref::<K>() {
            Some(v) => v,
            None => kind_mismatch("ErasedObj"),
        }
    }

    #[inline]
    pub(crate) fn downcast_mut<K: ApiKind>(&mut self) -> &mut K {
        match self.0.as_any_mut().downcast_mut::<K>() {
            Some(v) => v,
            None => kind_mismatch("ErasedObj"),
        }
    }
}

impl Clone for ErasedObj {
    fn clone(&self) -> Self {
        self.0.clone_boxed()
    }
}

impl Deref for ErasedObj {
    type Target = dyn DynApiObj;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl DerefMut for ErasedObj {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.0
    }
}

/// Type-erased contiguous `Vec<K>` for `LIST` / `DELETECOLLECTION` (zero
/// per-item heap allocation).
pub(crate) struct ErasedVec {
    ops: &'static KindOps,
    inner: Box<dyn Any + Send + Sync>,
}

impl ErasedVec {
    pub(crate) fn new(ops: &'static KindOps) -> Self {
        Self {
            ops,
            inner: (ops.new_vec)(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_typed<K: ApiKind>(items: Vec<K>) -> Self {
        Self {
            ops: kind_ops_of::<K>(),
            inner: Box::new(items),
        }
    }

    pub(crate) fn len(&self) -> usize {
        (self.ops.vec_len)(&*self.inner)
    }

    pub(crate) fn into_typed<K: ApiKind>(self) -> Vec<K> {
        match self.inner.downcast::<Vec<K>>() {
            Ok(v) => *v,
            Err(_) => kind_mismatch("ErasedVec"),
        }
    }

    pub(crate) fn decode_and_push_if_matches(
        &mut self,
        entry: &KvEntry,
        ip_families: ClusterIpFamilies,
        sel: &Selectors,
    ) -> ApiResult<bool> {
        (self.ops.vec_decode_and_push_if_matches)(&mut *self.inner, entry, ip_families, sel)
    }

    pub(crate) fn clear_type_meta_all(&mut self) {
        (self.ops.vec_clear_type_meta_all)(&mut *self.inner);
    }

    pub(crate) fn ns_name_at(&self, index: usize) -> Option<(&str, &str)> {
        (self.ops.vec_ns_name_at)(&*self.inner, index)
    }

    pub(crate) fn meta_at(&self, index: usize) -> Option<&ObjectMeta> {
        (self.ops.vec_meta_at)(&*self.inner, index)
    }

    pub(crate) fn encode_raw_items(self, format: WireFormat) -> ApiResult<Vec<RawItem>> {
        (self.ops.vec_encode_raw_items)(self.inner, format)
    }

    pub(crate) fn encode_list(
        self,
        meta: ListMeta,
        format: WireFormat,
        pretty: bool,
    ) -> ApiResult<Vec<u8>> {
        (self.ops.vec_encode_list)(self.inner, meta, format, pretty)
    }

    pub(crate) fn encode_table(
        self,
        meta: &ListMeta,
        opts: &TableOptions,
    ) -> Result<Table, WireError> {
        (self.ops.vec_encode_table)(self.inner, meta, opts)
    }

    pub(crate) fn encode_partial_list(
        self,
        meta: ListMeta,
        format: WireFormat,
        version: MetaVersion,
    ) -> ApiResult<Vec<u8>> {
        (self.ops.vec_encode_partial_list)(self.inner, meta, format, version)
    }

    pub(crate) fn for_each_item(
        &self,
        f: &mut dyn FnMut(usize, &dyn DynApiObj) -> ApiResult<()>,
    ) -> ApiResult<()> {
        (self.ops.vec_for_each)(&*self.inner, f)
    }

    /// Visits items starting at `start` in O(1), stopping early when `f`
    /// returns `Ok(false)`.
    pub(crate) fn for_each_item_from(
        &self,
        start: usize,
        f: &mut dyn FnMut(usize, &dyn DynApiObj) -> ApiResult<bool>,
    ) -> ApiResult<()> {
        (self.ops.vec_for_each_from)(&*self.inner, start, f)
    }
}

/// Static metadata and function-pointer table for one [`ApiKind`].
#[allow(clippy::type_complexity)]
pub(crate) struct KindOps {
    pub def: &'static ResourceDef,
    pub msg_id: MsgId,
    pub gc_policy: GarbageCollectionPolicy,
    pub declarative_validation: bool,
    pub main_reset: Option<&'static [&'static [&'static str]]>,
    pub status_reset: Option<&'static [&'static [&'static str]]>,
    pub approval_reset: Option<&'static [&'static [&'static str]]>,
    pub supports_alternate_json: bool,
    pub noop_name_generator: bool,
    pub metadata_only_proto_decode: bool,
    pub raw_proto_passthrough: bool,

    pub type_id: fn() -> TypeId,
    pub default_obj: fn() -> ErasedObj,
    pub convert_field_label: fn(&str) -> Option<&'static str>,

    pub decode_from_storage: fn(&[u8], &DecodeOptions) -> Result<ErasedObj, WireError>,
    pub decode_wire:
        fn(&[u8], WireFormat, &DecodeOptions, &mut Vec<String>) -> Result<ErasedObj, WireError>,
    pub decode_json: fn(&[u8], &DecodeOptions, &mut Vec<String>) -> Result<ErasedObj, WireError>,
    pub decode_alternate_json: fn(
        &str,
        &str,
        &[u8],
        &DecodeOptions,
        &mut Vec<String>,
    ) -> Option<Result<ErasedObj, WireError>>,

    pub eq: fn(&ErasedObj, &ErasedObj) -> bool,
    pub prepare_for_update: fn(&mut ErasedObj, &ErasedObj),
    pub stamp_update_time: fn(&mut ErasedObj, &ErasedObj, Time),
    pub adopt_status: fn(&mut ErasedObj, &ErasedObj),
    pub adopt_status_at: fn(&mut ErasedObj, &ErasedObj, Time),
    pub stamp_status_update_time: fn(&mut ErasedObj, &ErasedObj, Time),
    pub finish_status_update: fn(&mut ErasedObj, &ErasedObj),
    pub spec_eq: fn(&ErasedObj, &ErasedObj) -> bool,
    pub validate_update: fn(&ErasedObj, &ErasedObj) -> ErrorList,
    pub warnings_on_update: fn(&ErasedObj, &ErasedObj, UpdateMode) -> Vec<String>,
    pub prepare_spec_subresource: fn(&mut ErasedObj, &ErasedObj, UpdateMode),
    pub validate_spec_subresource: fn(&ErasedObj, &ErasedObj, UpdateMode) -> ErrorList,
    pub validate_status_update: fn(&ErasedObj, &ErasedObj) -> ErrorList,
    pub validate_finalize_update: fn(&ErasedObj, &ErasedObj) -> ErrorList,
    pub adopt_approval_at: fn(&mut ErasedObj, &ErasedObj, Time),
    pub validate_approval_update: fn(&ErasedObj, &ErasedObj) -> ErrorList,
    pub adopt_ephemeral_containers: fn(&mut ErasedObj, &ErasedObj, &ErasedObj),
    pub validate_ephemeral_containers_update: fn(&ErasedObj, &ErasedObj) -> ErrorList,
    pub signer_permission:
        for<'s> fn(&'s ErasedObj, &ErasedObj, UpdateMode) -> Option<(&'static str, &'s str)>,

    pub encode_empty_list: fn(ListMeta, WireFormat) -> ApiResult<Vec<u8>>,
    pub encode_empty_partial_list: fn(ListMeta, WireFormat, MetaVersion) -> ApiResult<Vec<u8>>,

    pub new_vec: fn() -> Box<dyn Any + Send + Sync>,
    pub vec_len: fn(&dyn Any) -> usize,
    pub vec_decode_and_push_if_matches:
        fn(&mut dyn Any, &KvEntry, ClusterIpFamilies, &Selectors) -> ApiResult<bool>,
    pub vec_clear_type_meta_all: fn(&mut dyn Any),
    pub vec_ns_name_at: for<'v> fn(&'v dyn Any, usize) -> Option<(&'v str, &'v str)>,
    pub vec_meta_at: for<'v> fn(&'v dyn Any, usize) -> Option<&'v ObjectMeta>,
    pub vec_encode_raw_items: fn(Box<dyn Any + Send + Sync>, WireFormat) -> ApiResult<Vec<RawItem>>,
    pub vec_encode_list:
        fn(Box<dyn Any + Send + Sync>, ListMeta, WireFormat, bool) -> ApiResult<Vec<u8>>,
    pub vec_encode_table:
        fn(Box<dyn Any + Send + Sync>, &ListMeta, &TableOptions) -> Result<Table, WireError>,
    pub vec_encode_partial_list:
        fn(Box<dyn Any + Send + Sync>, ListMeta, WireFormat, MetaVersion) -> ApiResult<Vec<u8>>,
    pub vec_for_each:
        fn(&dyn Any, &mut dyn FnMut(usize, &dyn DynApiObj) -> ApiResult<()>) -> ApiResult<()>,
    pub vec_for_each_from: fn(
        &dyn Any,
        usize,
        &mut dyn FnMut(usize, &dyn DynApiObj) -> ApiResult<bool>,
    ) -> ApiResult<()>,
}

impl KindOps {
    #[inline]
    pub(crate) const fn qr(&self) -> rk_api_meta::GroupResource<'static> {
        gr(self.def.group, self.def.resource)
    }
}

/// Returns the `'static` [`KindOps`] vtable for concrete kind `K`.
#[allow(clippy::too_many_lines)]
pub(crate) const fn kind_ops_of<K: ApiKind>() -> &'static KindOps {
    const {
        &KindOps {
            def: K::DEF,
            msg_id: K::MSG,
            gc_policy: K::GC_POLICY,
            declarative_validation: K::DECLARATIVE_VALIDATION,
            main_reset: K::MAIN_RESET,
            status_reset: K::STATUS_RESET,
            approval_reset: K::APPROVAL_RESET,
            supports_alternate_json: K::SUPPORTS_ALTERNATE_JSON,
            noop_name_generator: K::NOOP_NAME_GENERATOR,
            metadata_only_proto_decode: K::METADATA_ONLY_PROTO_DECODE,
            raw_proto_passthrough: K::RAW_PROTO_PASSTHROUGH,

            type_id: TypeId::of::<K>,
            default_obj: || ErasedObj::new(K::default()),
            convert_field_label: K::convert_field_label,

            decode_from_storage: |raw, opts| K::decode_from_storage(raw, opts).map(ErasedObj::new),
            decode_wire: |raw, fmt, opts, warnings| {
                rk_wire::decode::<K>(raw, fmt, opts, warnings).map(ErasedObj::new)
            },
            decode_json: |raw, opts, warnings| {
                rk_wire::decode_json::<K>(raw, opts, warnings).map(ErasedObj::new)
            },
            decode_alternate_json: |av, kind, raw, opts, warnings| {
                K::decode_alternate_json(av, kind, raw, opts, warnings)
                    .map(|r| r.map(ErasedObj::new))
            },

            eq: |a, b| a.downcast_ref::<K>() == b.downcast_ref::<K>(),
            prepare_for_update: |new, old| {
                new.downcast_mut::<K>()
                    .prepare_for_update(old.downcast_ref::<K>());
            },
            stamp_update_time: |new, old, now| {
                new.downcast_mut::<K>()
                    .stamp_update_time(old.downcast_ref::<K>(), now);
            },
            adopt_status: |base, new| {
                base.downcast_mut::<K>()
                    .adopt_status(new.downcast_ref::<K>());
            },
            adopt_status_at: |base, new, now| {
                base.downcast_mut::<K>()
                    .adopt_status_at(new.downcast_ref::<K>(), now);
            },
            stamp_status_update_time: |base, old, now| {
                base.downcast_mut::<K>()
                    .stamp_status_update_time(old.downcast_ref::<K>(), now);
            },
            finish_status_update: |base, old| {
                base.downcast_mut::<K>()
                    .finish_status_update(old.downcast_ref::<K>());
            },
            spec_eq: |new, old| new.downcast_ref::<K>().spec_eq(old.downcast_ref::<K>()),
            validate_update: |new, old| {
                new.downcast_ref::<K>()
                    .validate_update(old.downcast_ref::<K>())
            },
            warnings_on_update: |new, old, mode| match mode {
                UpdateMode::Main => new
                    .downcast_ref::<K>()
                    .warnings_on_update(old.downcast_ref::<K>()),
                UpdateMode::Status => new.downcast_ref::<K>().warnings_on_status_update(),
                _ => Vec::new(),
            },
            prepare_spec_subresource: |new, old, mode| {
                new.downcast_mut::<K>()
                    .prepare_spec_subresource(old.downcast_ref::<K>(), mode);
            },
            validate_spec_subresource: |new, old, mode| {
                new.downcast_ref::<K>()
                    .validate_spec_subresource(old.downcast_ref::<K>(), mode)
            },
            validate_status_update: |new, old| {
                new.downcast_ref::<K>()
                    .validate_status_update(old.downcast_ref::<K>())
            },
            validate_finalize_update: |new, old| {
                new.downcast_ref::<K>()
                    .validate_finalize_update(old.downcast_ref::<K>())
            },
            adopt_approval_at: |base, new, now| {
                base.downcast_mut::<K>()
                    .adopt_approval_at(new.downcast_ref::<K>(), now);
            },
            validate_approval_update: |new, old| {
                new.downcast_ref::<K>()
                    .validate_approval_update(old.downcast_ref::<K>())
            },
            adopt_ephemeral_containers: |base, new, old| {
                base.downcast_mut::<K>()
                    .adopt_ephemeral_containers(new.downcast_ref::<K>(), old.downcast_ref::<K>());
            },
            validate_ephemeral_containers_update: |new, old| {
                new.downcast_ref::<K>()
                    .validate_ephemeral_containers_update(old.downcast_ref::<K>())
            },
            signer_permission: |new, old, mode| {
                new.downcast_ref::<K>()
                    .signer_permission(old.downcast_ref::<K>(), mode)
            },

            encode_empty_list: |meta, fmt| encode_msg(&K::new_list(meta, Vec::new()), fmt, false),
            encode_empty_partial_list: |meta, fmt, ver| {
                encode_partial_list(&K::new_list(meta, Vec::new()), fmt, ver)
            },

            new_vec: || Box::new(Vec::<K>::new()),
            vec_len: |any| any.downcast_ref::<Vec<K>>().map_or(0, Vec::len),
            vec_decode_and_push_if_matches: |any, entry, ip_families, sel| {
                let Some(items) = any.downcast_mut::<Vec<K>>() else {
                    kind_mismatch("ErasedVec");
                };
                let mut obj = decode_stored::<K>(entry)?;
                if let Some(svc) = obj.service_mut() {
                    crate::alloc::default_on_read_service(svc, ip_families);
                }
                if sel.matches(&obj) {
                    clear_type_meta(&mut obj);
                    items.push(obj);
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            vec_clear_type_meta_all: |any| {
                if let Some(items) = any.downcast_mut::<Vec<K>>() {
                    items.iter_mut().for_each(clear_type_meta);
                }
            },
            vec_ns_name_at: |any, idx| {
                let items = any.downcast_ref::<Vec<K>>()?;
                let item = items.get(idx)?;
                let meta = item.meta();
                Some((meta.namespace.as_str(), meta.name.as_str()))
            },
            vec_meta_at: |any, idx| {
                let items = any.downcast_ref::<Vec<K>>()?;
                items.get(idx).map(ApiKind::meta)
            },
            vec_encode_raw_items: |any, fmt| {
                let Ok(items) = any.downcast::<Vec<K>>() else {
                    kind_mismatch("ErasedVec");
                };
                let mut raw = Vec::with_capacity(items.len());
                for mut it in *items {
                    it.stamp_type_meta();
                    raw.push(RawItem {
                        body: encode_msg(&it, fmt, false)?,
                        resource_version: core::mem::take(&mut it.meta_mut().resource_version),
                    });
                }
                Ok(raw)
            },
            vec_encode_list: |any, meta, fmt, pretty| {
                let Ok(items) = any.downcast::<Vec<K>>() else {
                    kind_mismatch("ErasedVec");
                };
                encode_msg(&K::new_list(meta, *items), fmt, pretty)
            },
            vec_encode_table: |any, meta, opts| {
                let Ok(mut items) = any.downcast::<Vec<K>>() else {
                    kind_mismatch("ErasedVec");
                };
                items.iter_mut().for_each(ApiKind::stamp_type_meta);
                K::table(&items, Some(meta), opts)
            },
            vec_encode_partial_list: |any, meta, fmt, ver| {
                let Ok(items) = any.downcast::<Vec<K>>() else {
                    kind_mismatch("ErasedVec");
                };
                encode_partial_list(&K::new_list(meta, *items), fmt, ver)
            },
            vec_for_each: |any, f| {
                let Some(items) = any.downcast_ref::<Vec<K>>() else {
                    return Ok(());
                };
                for (i, item) in items.iter().enumerate() {
                    f(i, item)?;
                }
                Ok(())
            },
            vec_for_each_from: |any, start, f| {
                let Some(items) = any.downcast_ref::<Vec<K>>() else {
                    return Ok(());
                };
                let Some(slice) = items.get(start..) else {
                    return Ok(());
                };
                for (offset, item) in slice.iter().enumerate() {
                    if !f(start + offset, item)? {
                        break;
                    }
                }
                Ok(())
            },
        }
    }
}

/// Looks up the `'static` [`KindOps`] vtable for a [`ResourceId`].
pub(crate) fn kind_ops(id: ResourceId) -> &'static KindOps {
    crate::with_kind!(id, |K| kind_ops_of::<K>())
}
