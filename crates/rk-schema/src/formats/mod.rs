//! OpenAPI v3 `format` checkers ported from upstream v1.37.3 (F-333).
//!
//! Upstream validates a CRD's string formats with the Go checkers that
//! `k8s.io/kube-openapi/pkg/validation/strfmt` registers
//! (`strfmt/default.go:149-206`); each checker here is a port of the Go code
//! it names.

mod mail;
mod net;
mod text;

pub(crate) use mail::is_email;
pub(crate) use net::{is_mac, is_request_uri, sloppy_parse_cidr, sloppy_parse_ip, std_parse_ip};
pub(crate) use text::{
    is_base64, is_bson_object_id, is_credit_card, is_date, is_date_time, is_duration, is_hexcolor,
    is_hostname, is_isbn10, is_isbn13, is_long_name, is_rgbcolor, is_short_name, is_ssn, is_uuid,
    is_uuid3, is_uuid4, is_uuid5,
};
