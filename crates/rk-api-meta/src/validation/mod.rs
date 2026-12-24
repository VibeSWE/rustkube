//! Shared validation primitives for every generated API group crate, ported
//! from `k8s.io/apimachinery` v0.37.3:
//!
//! | Rust                         | Upstream                                              |
//! |------------------------------|-------------------------------------------------------|
//! | [`FieldPath`]                | `util/validation/field.Path` (`String()` form)        |
//! | [`FieldError`], [`FieldErrorType`], [`BadValue`] | `field.Error`, `field.ErrorType`, `BadValue` |
//! | [`ErrorList`]                | `field.ErrorList` (+ `errors.NewInvalid` → 422)       |
//! | [`is_dns1123_label`] & co.   | `util/validation` (`IsDNS1123Label`, ...)             |
//! | [`validate_object_meta`] & co. | `api/validation` (`ValidateObjectMeta`, ...) and `apis/meta/v1/validation` |
//!
//! Every message string is copied from upstream so that an [`ErrorList`]
//! rendered through [`ErrorList::to_status`] is byte-identical to the
//! `metav1.Status` a stock kube-apiserver returns for the same object.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

mod delegation;
mod field;
mod names;
mod object;

pub use self::delegation::{
    DELEGATION_ANNOTATIONS, GROUP_TEMPLATE_NAME_ANNOTATION, IMMUTABLE_JOB_ANNOTATIONS,
    PARENT_COMPOSITE_POD_GROUP_ANNOTATION, WORKLOAD_NAME_ANNOTATION,
    validate_delegation_annotations, validate_delegation_annotations_update,
};
pub use self::field::{
    BadValue, ErrorList, FieldError, FieldErrorType, FieldPath, json_quote, json_string_list,
    json_string_map,
};
pub use self::names::{
    DNS1035_LABEL_MAX_LENGTH, DNS1123_LABEL_MAX_LENGTH, DNS1123_SUBDOMAIN_MAX_LENGTH,
    LABEL_VALUE_MAX_LENGTH, QUALIFIED_NAME_MAX_LENGTH, TOTAL_ANNOTATION_SIZE_LIMIT, ValidateNameFn,
    WEBHOOK_SERVICE_PATH_ECHO_MAX, WEBHOOK_SERVICE_PATH_MAX_ERRORS, cidr_contains,
    first_webhook_service_path_error, inclusive_range_error, is_config_map_key, is_dns1035_label,
    is_dns1123_label, is_dns1123_subdomain, is_domain_prefixed_path, is_env_var_name,
    is_http_header_name, is_qualified_name, is_valid_cidr, is_valid_cidr_for_legacy_field,
    is_valid_cidr_strict, is_valid_ip, is_valid_ip_for_legacy_field, is_valid_ip_strict,
    is_valid_label_value, is_valid_path_segment_name, is_valid_percent, is_valid_port_name,
    is_valid_port_num, is_wildcard_dns1123_subdomain, mask_ip, max_len_error, name_is_dns_label,
    name_is_dns_subdomain, name_is_dns1035_label, parse_cidr_sloppy, parse_ip_sloppy,
    validate_path_segment_name, webhook_service_path_echo, webhook_service_path_errors,
};
pub use self::object::{
    FIELD_IMMUTABLE_ERROR_MSG, IS_NEGATIVE_ERROR_MSG, IS_NOT_POSITIVE_ERROR_MSG,
    LabelSelectorValidationOptions, invalid_each, label_selector_has_invalid_label_value,
    validate_annotations, validate_declared_immutable, validate_dns1123_label,
    validate_dns1123_subdomain, validate_finalizers, validate_immutable_field,
    validate_immutable_field_semantic, validate_label_name, validate_label_selector,
    validate_label_selector_with_options, validate_labels, validate_nonnegative_field,
    validate_object_meta, validate_object_meta_update, validate_owner_references,
    validate_positive_field, validate_qualified_name,
};
pub use self::object::{
    STANDARD_FINALIZERS, is_standard_finalizer_name, validate_generic_object_meta,
    validate_generic_object_meta_update, validate_kube_finalizer_name,
};
