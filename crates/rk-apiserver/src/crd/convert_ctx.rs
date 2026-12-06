//! Asynchronous `strategy: Webhook` conversion for the synchronous custom
//! resource object model.
//!
//! Storage encode / decode, splicing and revalidation of custom resources
//! are synchronous ([`super::object`]). A conversion webhook call is never
//! made from inside them (no helper thread, no blocking wait, no
//! `block_in_place`): [`with_conversions`] runs the synchronous code under
//! a per-call conversion context in which [`webhook_convert`] answers from
//! the context's cache or — on a miss — records the needed conversion and
//! returns a placeholder (the input relabelled with the desired
//! `apiVersion`). When the run recorded misses its result is discarded,
//! the misses are converted **asynchronously on the caller's task** — ONE
//! `ConversionReview` per `(CRD, desired version)`, so a whole list page is
//! converted by one call — and the synchronous code runs again against the
//! filled cache (bounded by [`MAX_ROUNDS`]). The synchronous code must
//! therefore be free of side effects (it only computes values).
//!
//! A computation whose later conversion DEPENDS on an earlier one's result
//! (a cross-version `/status` splice: storage → request version, splice,
//! request → storage version) calls [`settled`] between the two: while the
//! run still waits for a conversion, `settled` aborts it, so the dependent
//! conversion is only ever asked for — and sent to the webhook — with the
//! REAL converted object, never with a relabelled placeholder (true
//! two-phase conversion: each phase is awaited before the next one runs).
//!
//! Outside a context [`webhook_convert`] fails closed. Dropping the
//! driving future cancels the in-flight webhook call.

use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use std::collections::HashMap;
use std::sync::Arc;

use rk_crd::WebhookConverter;
use serde_json::Value;

use crate::error::{ApiError, ApiResult};

/// Most re-runs of one synchronous computation (each round resolves every
/// conversion the previous one asked for; a two-phase `/status` splice
/// needs four).
pub(crate) const MAX_ROUNDS: usize = 8;

/// Most serialized input bytes of one `ConversionReview` batch: a large
/// conversion (an unpaginated cross-version LIST) is split into bounded
/// reviews whose responses stay far below the webhook client's response
/// limit ([`crate::webhook::client::MAX_RESPONSE_BYTES`]).
pub(crate) const MAX_BATCH_INPUT_BYTES: usize = 512 * 1024;
/// Most objects of one `ConversionReview` batch.
pub(crate) const MAX_BATCH_OBJECTS: usize = 64;
const _: () = assert!(
    MAX_BATCH_INPUT_BYTES < crate::webhook::client::MAX_RESPONSE_BYTES && MAX_BATCH_OBJECTS > 0
);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    crd: String,
    desired: String,
    input: String,
}

/// Conversions already made by the webhook within one context.
#[derive(Debug, Default)]
pub(crate) struct ConversionCache {
    done: HashMap<Key, Value>,
}

/// A conversion a synchronous run asked for.
#[derive(Debug)]
pub(crate) struct Miss {
    conv: Arc<WebhookConverter>,
    key: Key,
    input: Value,
}

#[derive(Debug, Default)]
struct Ctx {
    cache: ConversionCache,
    misses: Vec<Miss>,
}

thread_local! {
    static CTX: RefCell<Option<Ctx>> = const { RefCell::new(None) };
}

#[cold]
#[inline(never)]
fn no_context() -> ApiError {
    ApiError::internal(
        "conversion webhook failed: conversion requested outside an asynchronous conversion context",
    )
}

/// The webhook conversion of `obj` to `desired` (an `apiVersion`): the
/// cached result, else a recorded miss answered by a placeholder.
///
/// # Errors
/// Called outside [`with_conversions`] (fails closed), or `obj` cannot be
/// serialized.
pub(crate) fn webhook_convert(
    conv: &Arc<WebhookConverter>,
    obj: &Value,
    desired: &str,
) -> ApiResult<Value> {
    let input = serde_json::to_string(obj)
        .map_err(|e| ApiError::internal(format!("failed to encode object: {e}")))?;
    let key = Key {
        crd: conv.crd_name.clone(),
        desired: desired.to_owned(),
        input,
    };
    CTX.with(|c| {
        let mut c = c.borrow_mut();
        let ctx = c.as_mut().ok_or_else(no_context)?;
        if let Some(v) = ctx.cache.done.get(&key) {
            return Ok(v.clone());
        }
        if !ctx.misses.iter().any(|m| m.key == key) {
            ctx.misses.push(Miss {
                conv: Arc::clone(conv),
                key,
                input: obj.clone(),
            });
        }
        let mut placeholder = obj.clone();
        if let Some(o) = placeholder.as_object_mut() {
            o.insert("apiVersion".to_owned(), Value::from(desired));
        }
        Ok(placeholder)
    })
}

/// A barrier between dependent conversions: `Err` while the current run
/// has asked for a conversion it has not received yet (the run's result is
/// then discarded and it is re-run once the conversion is made), so
/// nothing after the barrier ever computes on — or sends to a webhook — a
/// placeholder. `Ok` outside a context and once every conversion the run
/// needed so far is cached.
///
/// # Errors
/// A conversion of this run is still pending.
pub(crate) fn settled() -> ApiResult<()> {
    let pending = CTX.with(|c| {
        c.borrow()
            .as_ref()
            .is_some_and(|ctx| !ctx.misses.is_empty())
    });
    if pending {
        return Err(conversion_pending());
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn conversion_pending() -> ApiError {
    ApiError::internal("conversion webhook failed: a dependent conversion is still pending")
}

/// Restores the previous context even when the synchronous code panics.
struct Scope {
    prev: Option<Option<Ctx>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(prev) = self.prev.take() {
            CTX.with(|c| *c.borrow_mut() = prev);
        }
    }
}

/// Runs `f` under a conversion context seeded with `cache`; returns its
/// output, the (unchanged) cache and the conversions it asked for.
pub(crate) fn run_sync<T>(
    cache: ConversionCache,
    f: impl FnOnce() -> T,
) -> (T, ConversionCache, Vec<Miss>) {
    let prev = CTX.with(|c| {
        c.replace(Some(Ctx {
            cache,
            misses: Vec::new(),
        }))
    });
    let mut scope = Scope { prev: Some(prev) };
    let out = f();
    let prev = scope.prev.take().unwrap_or_default();
    let ctx = CTX.with(|c| c.replace(prev)).unwrap_or_default();
    (out, ctx.cache, ctx.misses)
}

/// Splits `list` (in order) into consecutive batches of at most
/// [`MAX_BATCH_OBJECTS`] objects and [`MAX_BATCH_INPUT_BYTES`] serialized
/// input bytes; every batch holds at least one object (a single larger
/// object travels alone).
fn batches(list: Vec<Miss>) -> Vec<Vec<Miss>> {
    let mut out: Vec<Vec<Miss>> = Vec::new();
    let mut cur: Vec<Miss> = Vec::new();
    let mut bytes = 0usize;
    for m in list {
        let n = m.key.input.len();
        if !cur.is_empty()
            && (cur.len() >= MAX_BATCH_OBJECTS || bytes.saturating_add(n) > MAX_BATCH_INPUT_BYTES)
        {
            out.push(core::mem::take(&mut cur));
            bytes = 0;
        }
        bytes = bytes.saturating_add(n);
        cur.push(m);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Converts every miss through its webhook into `cache`: the misses of one
/// `(CRD, desired version)` go in as few `ConversionReview`s as the batch
/// bounds allow ([`MAX_BATCH_OBJECTS`] / [`MAX_BATCH_INPUT_BYTES`]: a page
/// of ordinary objects is ONE review, an oversized one several bounded
/// reviews).
///
/// # Errors
/// A failed or invalid conversion (fails closed).
pub(crate) async fn resolve(cache: &mut ConversionCache, misses: Vec<Miss>) -> ApiResult<()> {
    let mut groups: Vec<(Arc<WebhookConverter>, String, Vec<Miss>)> = Vec::new();
    for m in misses {
        let pos = groups
            .iter()
            .position(|(c, d, _)| Arc::ptr_eq(c, &m.conv) && *d == m.key.desired);
        match pos.and_then(|i| groups.get_mut(i)) {
            Some((_, _, list)) => list.push(m),
            None => groups.push((Arc::clone(&m.conv), m.key.desired.clone(), vec![m])),
        }
    }
    for (conv, desired, list) in groups {
        for batch in batches(list) {
            let inputs: Vec<Value> = batch.iter().map(|m| m.input.clone()).collect();
            let out = conv
                .convert(&inputs, &desired)
                .await
                .map_err(|e| ApiError::internal(format!("conversion webhook failed: {e}")))?;
            for (m, v) in batch.into_iter().zip(out) {
                cache.done.insert(m.key, v);
            }
        }
    }
    Ok(())
}

/// A `'static` [`resolve`] (for poll-driven watch streams).
pub(crate) type Resolving = Pin<Box<dyn Future<Output = ApiResult<ConversionCache>> + Send>>;

/// [`resolve`] owning its inputs.
pub(crate) fn resolve_owned(cache: ConversionCache, misses: Vec<Miss>) -> Resolving {
    Box::pin(async move {
        let mut cache = cache;
        resolve(&mut cache, misses).await?;
        Ok(cache)
    })
}

/// Runs the side-effect-free synchronous computation `f` with every
/// webhook conversion it needs made asynchronously on the caller's task
/// (re-running `f` until it needs no new conversion).
///
/// # Errors
/// `f`'s error, a failed conversion, or more than [`MAX_ROUNDS`] rounds.
pub(crate) async fn with_conversions<T>(mut f: impl FnMut() -> ApiResult<T>) -> ApiResult<T> {
    let mut cache = ConversionCache::default();
    for _ in 0..MAX_ROUNDS {
        let misses = {
            let (out, c, misses) = run_sync(cache, &mut f);
            cache = c;
            if misses.is_empty() {
                return out;
            }
            misses
        };
        resolve(&mut cache, misses).await?;
    }
    Err(ApiError::internal(
        "conversion webhook failed: custom resource conversion did not settle",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn miss(conv: &Arc<WebhookConverter>, i: usize, bytes: usize) -> Miss {
        Miss {
            conv: Arc::clone(conv),
            key: Key {
                crd: "c".to_owned(),
                desired: "v2".to_owned(),
                // Sortable index prefix, padded to `bytes`.
                input: format!("{i:08}{}", "x".repeat(bytes.saturating_sub(8))),
            },
            input: Value::Null,
        }
    }

    #[test]
    fn batches_are_bounded_and_never_empty() {
        let conv = Arc::new(
            rk_crd::conversion::converter_of(
                "c",
                "Webhook",
                Some(&rk_api_apiextensions::WebhookConversion::default()),
            )
            .unwrap(),
        );
        // Small objects: at most MAX_BATCH_OBJECTS per batch.
        let small: Vec<Miss> = (0..150).map(|i| miss(&conv, i, 10)).collect();
        let b = batches(small);
        assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), vec![64, 64, 22]);
        // Large objects: bounded by bytes, order kept.
        let big: Vec<Miss> = (0..10).map(|i| miss(&conv, i, 200 * 1024)).collect();
        let b = batches(big);
        assert_eq!(
            b.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![2, 2, 2, 2, 2]
        );
        let order: Vec<String> = b.into_iter().flatten().map(|m| m.key.input).collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]));
        // An object above the byte bound travels alone.
        let huge: Vec<Miss> = (0..3).map(|i| miss(&conv, i, 600 * 1024)).collect();
        assert_eq!(batches(huge).len(), 3);
        assert!(batches(Vec::new()).is_empty());
    }
}
