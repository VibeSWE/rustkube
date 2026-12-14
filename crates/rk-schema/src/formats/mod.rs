//! OpenAPI v3 `format` checkers ported from upstream v1.37.3 (F-333).
//!
//! Upstream validates a CRD's string formats with the Go checkers that
//! `k8s.io/kube-openapi/pkg/validation/strfmt` registers
//! (`strfmt/default.go:149-206`); each checker here is a port of the Go code
//! it names.

mod mail;
mod net;

pub(crate) use mail::is_email;
pub(crate) use net::{is_mac, is_request_uri, sloppy_parse_cidr, sloppy_parse_ip, std_parse_ip};
