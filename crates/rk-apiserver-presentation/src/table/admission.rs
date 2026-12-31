//! Server-side admissionregistration.k8s.io/v1 table printers.
use super::dispatch;
use rk_api_admissionregistration::{
    MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
    ParamKind, ParamRef, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
    ValidatingWebhookConfiguration,
};
use rk_api_meta::{LabelSelector, ListMeta, Table};
use rk_wire::table::{AGE, Column, NAME, Row, col};
use rk_wire::{TableOptions, WireError};
use std::fmt::{self, Write as _};

const WEBHOOKS: &[Column] = &[
    NAME,
    col(
        "Webhooks",
        "integer",
        "Webhooks indicates the number of webhooks registered in this configuration",
    ),
    AGE,
];
const PARAM_KIND: Column = col(
    "ParamKind",
    "string",
    "ParamKind specifies the kind of resources used to parameterize this policy",
);
const VALIDATING: &[Column] = &[
    NAME,
    col(
        "Validations",
        "integer",
        "Validations indicates the number of validation rules defined in this configuration",
    ),
    PARAM_KIND,
    AGE,
];
const MUTATING: &[Column] = &[
    NAME,
    col(
        "Mutations",
        "integer",
        "Mutation indicates the number of mutations rules defined in this configuration",
    ),
    PARAM_KIND,
    AGE,
];
const BINDINGS: &[Column] = &[
    NAME,
    col(
        "PolicyName",
        "string",
        "PolicyName indicates the policy definition which the policy binding binded to",
    ),
    col(
        "ParamRef",
        "string",
        "ParamRef indicates the param resource which sets the configuration param",
    ),
    AGE,
];

fn push_kind(row: &mut Row, param: Option<&ParamKind>) {
    if let Some(p) = param {
        row.push_formatted(format_args!("{}/{}", p.api_version, p.kind));
    } else {
        row.push_str("<unset>");
    }
}

// The upstream binding printer calls the generated LabelSelector.String()
// method, which prints the Go structure, including empty maps and slices.
struct Selector<'a>(&'a LabelSelector);

impl fmt::Display for Selector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("&LabelSelector{MatchLabels:map[string]string{")?;
        for (k, v) in self.0.match_labels.iter().flatten() {
            write!(f, "{k}: {v},")?;
        }
        f.write_str("},MatchExpressions:[]LabelSelectorRequirement{")?;
        for expr in &self.0.match_expressions {
            write!(
                f,
                "LabelSelectorRequirement{{Key:{},Operator:{},Values:[",
                expr.key, expr.operator
            )?;
            for (i, v) in expr.values.iter().enumerate() {
                if i > 0 {
                    f.write_char(' ')?;
                }
                f.write_str(v)?;
            }
            f.write_str("],},")?;
        }
        f.write_str("},}")
    }
}

fn push_ref(row: &mut Row, param: Option<&ParamRef>) {
    match param {
        Some(p) if !p.name.is_empty() => {
            let ns = if p.namespace.is_empty() {
                "*"
            } else {
                &p.namespace
            };
            row.push_formatted(format_args!("{ns}/{}", p.name));
        }
        _ => {
            if let Some(selector) = param.and_then(|p| p.selector.as_deref()) {
                row.push_formatted(format_args!("{}", Selector(selector)));
            } else {
                row.push_str("<unset>");
            }
        }
    }
}

/// Server-side table for ValidatingWebhookConfiguration.
pub fn validating_webhook_configuration(
    items: &[ValidatingWebhookConfiguration],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, WEBHOOKS, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_int(i64::try_from(obj.webhooks.len()).unwrap_or(i64::MAX));
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}

/// Server-side table for ValidatingAdmissionPolicy.
pub fn validating_admission_policy(
    items: &[ValidatingAdmissionPolicy],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, VALIDATING, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_int(i64::try_from(obj.spec.validations.len()).unwrap_or(i64::MAX));
        push_kind(row, obj.spec.param_kind.as_deref());
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}

/// Server-side table for ValidatingAdmissionPolicyBinding.
pub fn validating_admission_policy_binding(
    items: &[ValidatingAdmissionPolicyBinding],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, BINDINGS, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_str(&obj.spec.policy_name);
        push_ref(row, obj.spec.param_ref.as_deref());
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}

/// Server-side table for MutatingWebhookConfiguration.
pub fn mutating_webhook_configuration(
    items: &[MutatingWebhookConfiguration],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, WEBHOOKS, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_int(i64::try_from(obj.webhooks.len()).unwrap_or(i64::MAX));
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}

/// Server-side table for MutatingAdmissionPolicy.
pub fn mutating_admission_policy(
    items: &[MutatingAdmissionPolicy],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, MUTATING, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_int(i64::try_from(obj.spec.mutations.len()).unwrap_or(i64::MAX));
        push_kind(row, obj.spec.param_kind.as_deref());
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}

/// Server-side table for MutatingAdmissionPolicyBinding.
pub fn mutating_admission_policy_binding(
    items: &[MutatingAdmissionPolicyBinding],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, BINDINGS, opts, |obj, now, row| {
        row.push_str(&obj.metadata.name);
        row.push_str(&obj.spec.policy_name);
        push_ref(row, obj.spec.param_ref.as_deref());
        row.push_age(&obj.metadata.creation_timestamp, now);
    })
}
