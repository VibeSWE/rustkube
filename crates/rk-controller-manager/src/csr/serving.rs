//! The opt-in renewal policy for `kubernetes.io/kubelet-serving` requests
//! ([`CsrControllerConfig::approve_serving_renewals`], see the parent module
//! docs).

use std::collections::BTreeMap;
use std::net::IpAddr;

use rk_api_certificates::CertificateSigningRequest;
use rk_api_core::ConfigMap;
use rk_authn::SIGNER_KUBELET_SERVING;
use rk_authn::csr::{NODE_CN_PREFIX, NODES_GROUP};
use rk_client_api::{GetOptions, ObjectRef, RequestContext, RkClient, Subresource, UpdateOptions};

#[cfg(doc)]
use super::CsrControllerConfig;
use super::{
    CLAIM_KEY_APPROVED_SERVING_SANS, CsrObj, NodeClaim, REASON_SERVING_RENEWAL, Step, claim_name,
    claim_scope, condition, is_approved, presented_cert_sha256, self_renewal_verdict,
};
use crate::resource::Kube;

/// The SANs an operator approved for a node's serving certificate
/// ([`CLAIM_KEY_APPROVED_SERVING_SANS`]), pinned to one ownership generation
/// of its claim. Both lists are canonical (sorted, no duplicates), so two
/// requests for the same names compare equal in any order.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovedServingSans {
    /// The claim's `ownerGeneration` when an operator approved them.
    pub owner_generation: u64,
    /// DNS SANs: the node's own name, or none.
    pub dns_names: Vec<String>,
    /// IP SANs (at least one).
    pub ip_addresses: Vec<IpAddr>,
}

impl ApprovedServingSans {
    /// The pin of `cm` (`None`: absent or malformed, which approves nothing).
    #[must_use]
    pub fn from_config_map(cm: &ConfigMap) -> Option<Self> {
        serde_json::from_str(cm.data.as_ref()?.get(CLAIM_KEY_APPROVED_SERVING_SANS)?).ok()
    }

    pub(super) fn write_into(&self, cm: &mut ConfigMap) {
        if let Ok(json) = serde_json::to_string(self) {
            cm.data
                .get_or_insert_with(BTreeMap::new)
                .insert(CLAIM_KEY_APPROVED_SERVING_SANS.to_owned(), json);
        }
    }
}

/// The node and canonical SANs of `csr` when it is a serving request the
/// renewal policy may handle: a valid `kubelet-serving` request, submitted by
/// the very node it names, for IP addresses and no DNS name but the node's
/// own. `owner_generation` is left `0` for the caller to fill in.
fn own_serving_request(csr: &CertificateSigningRequest) -> Option<(String, ApprovedServingSans)> {
    if csr.spec.signer_name != SIGNER_KUBELET_SERVING {
        return None;
    }
    let parsed = rk_authn::parse_csr_pem(csr.spec.request.as_deref()?).ok()?;
    let node = rk_authn::validate_kubelet_serving_csr(&parsed, &csr.spec.usages).ok()?;
    let own = csr.spec.username.strip_prefix(NODE_CN_PREFIX) == Some(node)
        && csr.spec.groups.iter().any(|g| g == NODES_GROUP);
    if !own || parsed.ip_addresses.is_empty() || parsed.dns_names.iter().any(|d| d != node) {
        return None;
    }
    let mut dns_names = parsed.dns_names.clone();
    dns_names.dedup();
    let mut ip_addresses: Vec<IpAddr> = parsed
        .ip_addresses
        .iter()
        .map(|ip| rk_authn::csr::canonical_ip(*ip))
        .collect();
    ip_addresses.sort_unstable();
    ip_addresses.dedup();
    let sans = ApprovedServingSans {
        owner_generation: 0,
        dns_names,
        ip_addresses,
    };
    Some((node.to_owned(), sans))
}

/// The serving-renewal policy ([`CsrControllerConfig::approve_serving_renewals`],
/// see the module docs) for one unfinished request:
///
/// * approved by an operator: its SANs are pinned into the node's claim,
///   BEFORE the certificate is published, then it is signed as usual;
/// * not approved, and exactly the pinned SANs: approved;
/// * approved by this policy earlier (an interrupted issuance) but no longer
///   matching (the pin or the claim's owner changed since): `Failed`;
/// * anything else: untouched ([`Step::Proceed`]).
pub(super) async fn serving_renewal_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    target: &ObjectRef,
    csr: &mut CsrObj,
    now: i64,
) -> Step {
    let Some((node, mut wanted)) = own_serving_request(&csr.0) else {
        return Step::Proceed;
    };
    let approved = is_approved(&csr.0);
    let auto_approved = approved
        && csr
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Approved" && c.reason == REASON_SERVING_RENEWAL);
    let Some(owner) = self_renewal_verdict(client, ctx, &csr.0, &node, now).await else {
        return Step::Return(false);
    };
    let claim = if owner.is_ok() {
        // `self_renewal_verdict` accepted the name, so it is claimable.
        let name = claim_name(&node).unwrap_or_default();
        match client
            .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
            .await
        {
            Ok(cm) => Some(cm),
            Err(e) if e.is_not_found() => None,
            Err(_) => return Step::Return(false),
        }
    } else {
        None
    };
    // The generation comes from the SAME snapshot as the pin, and the pin is
    // written under that snapshot's `resourceVersion`. A takeover between the
    // verdict and this read advances the generation, so the verdict's owner
    // is checked again on the snapshot itself.
    let claim = claim.and_then(|cm| {
        let held = NodeClaim::from_config_map(&cm.0)?;
        let current = held.node == node
            && presented_cert_sha256(&csr.0).is_some_and(|fp| held.has_fingerprint(fp));
        current.then_some((cm, held.owner_generation))
    });
    let pinned = claim.as_ref().and_then(|(cm, generation)| {
        wanted.owner_generation = *generation;
        ApprovedServingSans::from_config_map(&cm.0)
    });
    let matches = pinned.as_ref() == Some(&wanted);
    if approved && !auto_approved {
        let Some((mut cm, _)) = claim.filter(|_| !matches) else {
            return Step::Proceed;
        };
        wanted.write_into(&mut cm.0);
        return match client
            .update_typed(ctx, &cm, &UpdateOptions::default())
            .await
        {
            Ok(_) => Step::Proceed,
            Err(e) if e.is_conflict() => Step::Retry,
            Err(_) => Step::Return(false),
        };
    }
    if approved && matches {
        return Step::Proceed;
    }
    if approved {
        csr.0.status.conditions.push(condition(
            "Failed",
            REASON_SERVING_RENEWAL,
            "The node's identity or its operator-approved serving SANs changed after this \
             renewal was auto-approved.",
        ));
        return match client
            .update_status(ctx, &*csr, &UpdateOptions::default())
            .await
        {
            Ok(_) => Step::Return(true),
            Err(e) if e.is_conflict() => Step::Retry,
            Err(_) => Step::Return(false),
        };
    }
    if !matches {
        return Step::Proceed;
    }
    csr.0.status.conditions.push(condition(
        "Approved",
        REASON_SERVING_RENEWAL,
        "Auto approving kubelet serving certificate renewal: same node identity and exactly the \
         SANs an operator approved before.",
    ));
    match client
        .update_subresource_typed(
            ctx,
            target,
            &Subresource::Custom("approval".to_owned()),
            &*csr,
            &UpdateOptions::default(),
        )
        .await
    {
        Ok(updated) => {
            *csr = updated;
            Step::Proceed
        }
        Err(e) if e.is_conflict() => Step::Retry,
        Err(_) => Step::Return(false),
    }
}
