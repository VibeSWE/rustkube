//! The [`ConversionTransport`] of `strategy: Webhook` CRDs.
//!
//! The HTTPS round trip runs on the **caller's own task**: the transport
//! returns a future that the request (or watch stream) awaits through its
//! conversion context ([`crate::crd::convert_ctx::with_conversions`]) — no
//! helper thread, no blocking wait, no `block_in_place`, so it works on a
//! current-thread runtime, also when the webhook itself calls back into
//! this API server. ONE deadline ([`CONVERSION_WEBHOOK_TIMEOUT_SECS`])
//! bounds the whole call: waiting for a concurrency slot, resolving the
//! target and the HTTPS exchange. Dropping the future (the caller went
//! away) or reaching the deadline cancels every part of it.
//!
//! Trust is the pipeline's pooled [`super::client::WebhookClient`] (strict
//! `caBundle`-only TLS, fail closed on empty / malformed bundles) and the
//! destination policy of [`ApiPipeline::webhook_address`] (no loopback,
//! link-local / metadata, unspecified or multicast addresses).

use std::sync::{Arc, Weak};
use std::time::Duration;

use rk_admission::policy::webhook::{WebhookTarget, parse_webhook_url};
use rk_api_apiextensions::WebhookClientConfig;
use rk_crd::ConversionTransport;
use rk_crd::conversion::{CONVERSION_WEBHOOK_TIMEOUT_SECS, ConversionFuture};
use rk_store_api::KvStore;
use tokio::sync::Semaphore;

use super::client::{CallError, Endpoint};
use crate::pipeline::ApiPipeline;

/// Concurrent conversion calls per pipeline (further calls wait for a slot
/// within their own deadline).
const MAX_IN_FLIGHT: usize = 64;

/// The on-caller-task conversion transport of one pipeline.
pub(crate) struct WebhookConversionTransport<S: KvStore> {
    pipeline: Weak<ApiPipeline<S>>,
    slots: Arc<Semaphore>,
}

impl<S: KvStore> core::fmt::Debug for WebhookConversionTransport<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookConversionTransport")
            .finish_non_exhaustive()
    }
}

fn target_of(c: &WebhookClientConfig) -> Result<WebhookTarget, CallError> {
    match (&c.url, &c.service) {
        (Some(url), None) => parse_webhook_url(url).map_err(CallError::Trust),
        (None, Some(s)) => {
            let target = WebhookTarget::Service {
                namespace: s.namespace.clone(),
                name: s.name.clone(),
                port: u16::try_from(s.port.unwrap_or(443))
                    .map_err(|_bad| CallError::Trust("invalid service port".to_owned()))?,
                // `""` / unset → `/` (upstream `ValidateWebhookService`).
                path: match s.path.as_deref() {
                    None | Some("") => "/".to_owned(),
                    Some(p) => p.to_owned(),
                },
            };
            // Never send a path the upstream segment rule refuses.
            target.checked_service_path().map_err(CallError::Trust)?;
            Ok(target)
        }
        _ => Err(CallError::Trust(
            "conversion webhook clientConfig must set exactly one of url or service".to_owned(),
        )),
    }
}

#[cold]
#[inline(never)]
fn deadline_exceeded() -> CallError {
    CallError::Call(format!(
        "context deadline exceeded (timeout {CONVERSION_WEBHOOK_TIMEOUT_SECS}s)"
    ))
}

/// One conversion call: slot, trust, resolution and exchange, all before
/// `deadline`.
async fn call<S>(
    pipeline: Weak<ApiPipeline<S>>,
    slots: Arc<Semaphore>,
    client: WebhookClientConfig,
    body: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, CallError>
where
    S: KvStore + Send + Sync + 'static,
{
    let _slot = slots
        .acquire_owned()
        .await
        .map_err(|_closed| CallError::Call("conversion webhook transport closed".to_owned()))?;
    let p = pipeline
        .upgrade()
        .ok_or_else(|| CallError::Call("the API server is shutting down".to_owned()))?;
    let ca = client.ca_bundle.as_deref().unwrap_or_default();
    p.hooks.client.tls_config(ca)?;
    let target = target_of(&client)?;
    let (addrs, server_name) = p.webhook_address(&target).await?;
    if deadline <= tokio::time::Instant::now() {
        return Err(deadline_exceeded());
    }
    let ep = Endpoint {
        addrs: &addrs,
        port: super::target_port(&target),
        server_name: &server_name,
        path: target.path(),
        ca_bundle: ca,
    };
    // The same absolute deadline, never a fresh `now + left` budget.
    p.hooks.client.post_until(&ep, body, deadline).await
}

impl<S> ConversionTransport for WebhookConversionTransport<S>
where
    S: KvStore + Send + Sync + 'static,
{
    fn post(&self, client: &WebhookClientConfig, body: Vec<u8>) -> ConversionFuture {
        let pipeline = self.pipeline.clone();
        let slots = Arc::clone(&self.slots);
        let client = client.clone();
        Box::pin(async move {
            // Bounded by the request deadline (read on the request's task,
            // which awaits this call).
            let deadline = crate::request_deadline::bound(
                tokio::time::Instant::now() + Duration::from_secs(CONVERSION_WEBHOOK_TIMEOUT_SECS),
            );
            let fut = call(pipeline, slots, client, body, deadline);
            match tokio::time::timeout_at(deadline, fut).await {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_elapsed) => Err(deadline_exceeded().to_string()),
            }
        })
    }
}

impl<S> ApiPipeline<S>
where
    S: KvStore + Send + Sync + 'static,
{
    /// Enables `strategy: Webhook` CRD conversion: installs the conversion
    /// transport (strict `caBundle`-only TLS, URL / Service targets resolved
    /// through this pipeline under its destination policy, the client
    /// identity and dial override of [`Self::with_webhook_options`]) into
    /// the CRD registry. Without it, conversions of `Webhook` CRDs fail
    /// closed.
    ///
    /// # Errors
    /// CRDs are not enabled.
    pub fn enable_conversion_webhooks(self: &Arc<Self>) -> crate::error::ApiResult<()> {
        let Some(st) = &self.crds else {
            return Err(crate::error::ApiError::internal(
                "conversion webhooks need CustomResourceDefinitions enabled",
            ));
        };
        let t = WebhookConversionTransport {
            pipeline: Arc::downgrade(self),
            slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        };
        st.registry.set_conversion_transport(Arc::new(t));
        Ok(())
    }
}
