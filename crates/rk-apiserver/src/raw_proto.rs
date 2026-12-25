//! Zero-decode `application/vnd.kubernetes.protobuf` fast paths for `GET` and
//! `LIST` on built-in kinds whose stored `k8s\0` envelope requires no read-side
//! conversion, normalization, or decoration ([`crate::kind::ApiKind::RAW_PROTO_PASSTHROUGH`]).
//!
//! Any entry that does not match the canonical `k8s\0` envelope layout or carries
//! a non-fixed-width `Revision` cleanly falls back to the full typed decode path.

use bytes::Bytes;
use rk_api_meta::ListMeta;
use rk_store_api::{KvStore, ListPage, REVISION_DIGITS, Revision, StoreError};
use rk_wire::{
    Method, Negotiated, ProtoRvSpan, Target, WireFormat, locate_protobuf_rv, protobuf_envelope_len,
    protobuf_len_field_size, write_protobuf_envelope_header, write_protobuf_envelope_trailer,
    write_protobuf_len_field_prefix,
};

use crate::erased::KindOps;
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{
    ApiPipeline, FRESH_LIST_RETRIES, ListParams, advance_cursor, check_cluster_scope_def,
    list_opts, list_page_error_def, rel_key, validate_list_params,
};
use crate::rest::{Call, ListCompressSink, RestReply, RestResponse, restage, take_stage};

/// One stored protobuf entry validated for direct `resourceVersion` splicing.
pub(crate) struct RawProtoItem {
    /// Complete stored `k8s\0` envelope bytes (shared `Bytes`, never copied).
    pub(crate) value: Bytes,
    /// Validated byte offsets of `ObjectMeta` and `resourceVersion` inside `value`.
    pub(crate) span: ProtoRvSpan,
    /// 13-digit ASCII encoding of `entry.mod_rev`.
    pub(crate) rv: [u8; REVISION_DIGITS],
    /// Exact encoded byte length of the spliced object body (no `k8s\0` envelope).
    pub(crate) body_len: usize,
}

impl RawProtoItem {
    fn try_from_entry(
        value: Bytes,
        mod_rev: Revision,
        api_version: &str,
        kind: &str,
    ) -> Option<Self> {
        let rv = mod_rev.to_fixed_ascii().ok()?;
        let span = locate_protobuf_rv(&value, api_version, kind)?;
        let body_len = span.new_body_len(rv.len());
        Some(Self {
            value,
            span,
            rv,
            body_len,
        })
    }
}

/// Returns `true` when `GET` can try the raw protobuf splice path.
#[inline]
pub(crate) fn can_raw_proto_get(ops: &KindOps, n: Negotiated, pretty: bool) -> bool {
    ops.raw_proto_passthrough
        && n.format == WireFormat::Protobuf
        && n.target == Target::Object
        && !pretty
        && ops.def.legacy_prefix().is_none()
}

/// Returns `true` when `LIST` can try the raw protobuf splice path.
#[inline]
pub(crate) fn can_raw_proto_list(
    ops: &KindOps,
    n: Negotiated,
    pretty: bool,
    raw_items: bool,
    lp: &ListParams,
) -> bool {
    ops.raw_proto_passthrough
        && n.format == WireFormat::Protobuf
        && n.target == Target::Object
        && !pretty
        && !raw_items
        && lp.label_selector.is_empty()
        && lp.field_selector.is_empty()
        && lp.shard_selector.is_empty()
        && ops.def.legacy_prefix().is_none()
}

/// Formats `RawProtoItem` bytes into a single buffered protobuf `<Kind>List`
/// (identity or inline compressed when `items.len() > 64`).
fn encode_raw_proto_list_buffered(
    ops: &KindOps,
    meta: &ListMeta,
    meta_len: usize,
    body_len: usize,
    items: &[RawProtoItem],
    n: Negotiated,
    accept_encoding: &str,
) -> ApiResult<RestReply> {
    let api_version = ops.def.api_version();
    let list_kind = ops.def.list_kind;
    let large_enc = crate::httpcache::negotiate_encoding(
        accept_encoding,
        crate::httpcache::GZIP_MIN_BYTES,
        true,
    );
    if items.len() > crate::list_stream::STREAM_LIST_MIN_ITEMS
        && matches!(
            large_enc,
            Some(crate::httpcache::ContentEncoding::Gzip | crate::httpcache::ContentEncoding::Zstd)
        )
    {
        let can_identity = crate::httpcache::encoding_qualities(accept_encoding).identity > 0.0;
        let target_enc = large_enc.unwrap_or(crate::httpcache::ContentEncoding::Gzip);
        let mut sink = ListCompressSink::new(target_enc, can_identity)?;
        let mut staged = take_stage();
        staged.clear();
        write_protobuf_envelope_header(&mut staged, api_version, list_kind, body_len);
        write_protobuf_len_field_prefix(&mut staged, 1, meta_len);
        if let Err(e) = rk_wire::encode_protobuf_body_with_len(meta, meta_len, &mut staged) {
            restage(staged);
            return Err(ApiError::wire(&e));
        }
        if let Err(e) = sink.write(&staged) {
            restage(staged);
            return Err(e);
        }
        for item in items {
            staged.clear();
            write_protobuf_len_field_prefix(&mut staged, 2, item.body_len);
            item.span
                .write_body_spliced(&item.value, &item.rv, &mut staged);
            if let Err(e) = sink.write(&staged) {
                restage(staged);
                return Err(e);
            }
        }
        staged.clear();
        write_protobuf_envelope_trailer(&mut staged);
        let write_res = sink.write(&staged);
        restage(staged);
        write_res?;
        let (body, encoded) = sink.finish()?;
        let mut headers = Vec::with_capacity(3);
        headers.push(("Cache-Control", "no-cache, private".to_owned()));
        if let Some(ce) = encoded.header_value() {
            headers.push(("Content-Encoding", ce.to_owned()));
            headers.push(("Vary", "Accept-Encoding".to_owned()));
        }
        return Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            headers,
            ..RestResponse::default()
        }));
    }

    let total = protobuf_envelope_len(api_version, list_kind, body_len);
    let mut body = Vec::with_capacity(total);
    write_protobuf_envelope_header(&mut body, api_version, list_kind, body_len);
    write_protobuf_len_field_prefix(&mut body, 1, meta_len);
    rk_wire::encode_protobuf_body_with_len(meta, meta_len, &mut body)
        .map_err(|e| ApiError::wire(&e))?;
    for item in items {
        write_protobuf_len_field_prefix(&mut body, 2, item.body_len);
        item.span
            .write_body_spliced(&item.value, &item.rv, &mut body);
    }
    write_protobuf_envelope_trailer(&mut body);
    Ok(RestReply::Response(RestResponse {
        code: 200,
        content_type: n.content_type(),
        body,
        headers: vec![("Cache-Control", "no-cache, private".to_owned())],
        ..RestResponse::default()
    }))
}

/// Attempts to build a spliced protobuf `GET` response directly from `entry`,
/// returning `None` if `entry` is not a canonical `k8s\0` envelope matching
/// `ops.def` or does not have a fixed-width `Revision`.
pub(crate) fn try_encode_raw_proto_get(
    ops: &KindOps,
    n: Negotiated,
    value: &Bytes,
    mod_rev: Revision,
) -> Option<RestReply> {
    let api_version = ops.def.api_version();
    let kind = ops.def.kind;
    let rv_bytes = mod_rev.to_fixed_ascii().ok()?;
    let span = locate_protobuf_rv(value, api_version, kind)?;
    let rv_str = core::str::from_utf8(&rv_bytes).ok()?.to_owned();
    let (body, shared_body) = if span.rv_matches(value, &rv_bytes) {
        (Vec::new(), Some(value.clone()))
    } else {
        let body_len = span.new_body_len(rv_bytes.len());
        let total = protobuf_envelope_len(api_version, kind, body_len);
        let mut out = Vec::with_capacity(total);
        span.write_envelope_spliced(value, api_version, kind, &rv_bytes, &mut out);
        (out, None)
    };
    Some(RestReply::Response(RestResponse {
        code: 200,
        content_type: n.content_type(),
        body,
        shared_body,
        warnings: Vec::new(),
        resource_version: rv_str,
        is_status: false,
        headers: vec![("Cache-Control", "no-cache, private".to_owned())],
    }))
}

impl<S: KvStore> ApiPipeline<S> {
    /// Fetches an entry without decoding and serves a spliced protobuf `GET`
    /// reply, falling back to full typed decode if the stored blob is not
    /// canonical.
    pub(crate) async fn get_reply_raw_proto(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        n: Negotiated,
        ns: &str,
    ) -> ApiResult<RestReply> {
        let name = c.name();
        if let Some(err) = ApiError::invalid_name_param(name) {
            return Err(err);
        }
        if ApiError::has_dot_segment(ns) || ApiError::has_dot_segment(name) {
            ApiError::validate_storage_key(&ops.def.key(ns, name))?;
        }
        let (_, entry) = self
            .fetch_entry_def(ops.def, ns, name)
            .await
            .map_err(|e| ApiError::store(ops.qr(), name, &e))?
            .ok_or_else(|| ApiError::not_found(ops.qr(), name))?;
        if let Some(reply) = try_encode_raw_proto_get(ops, n, &entry.value, entry.mod_rev) {
            return Ok(reply);
        }
        let mut obj = self.decode_stored_for_read_erased(ops, &entry)?;
        obj.stamp_type_meta();
        self.object_reply_erased(ops, c, n, 200, &*obj, Vec::new())
    }

    /// Attempts to serve an unfiltered protobuf `LIST` directly from stored
    /// `k8s\0` envelopes, returning `Ok(None)` if any entry requires full
    /// typed decoding (caller falls back to `list_erased`).
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn try_list_raw_proto(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        n: Negotiated,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<Option<RestReply>> {
        check_cluster_scope_def(ops.def, ns)?;
        validate_list_params(p)?;
        let prefix = ops.def.collection_prefix(ns);
        ApiError::validate_storage_key(&prefix)?;
        let (at, start_from) = self
            .list_start_with_confirmed(p, &prefix, c.confirmed_read_index)
            .await?;
        let limit = if p.resource_version == "0" && p.continue_token.is_empty() {
            0
        } else {
            usize::try_from(p.limit).unwrap_or(0)
        };
        let is_continuation = start_from.is_some();
        let mut require_lease = at.is_some() && is_continuation;
        let api_version = ops.def.api_version();
        let kind = ops.def.kind;

        let mut fresh_retries = 0u8;
        let (pinned, cont, remaining, items) = 'fresh: loop {
            let mut cursor = start_from.clone();
            let mut pinned = at;
            let mut cont: Option<String> = None;
            let mut remaining: Option<u64> = None;
            let mut items: Vec<RawProtoItem> = if limit > 0 {
                Vec::with_capacity(limit.min(1024))
            } else {
                Vec::new()
            };
            loop {
                let fetch_limit = if limit > 0 {
                    limit.saturating_sub(items.len())
                } else {
                    0
                };
                let opts = list_opts(cursor.as_deref(), fetch_limit, pinned, require_lease);
                let page: ListPage = match self
                    .list_page_with_lease_fallback(prefix.as_bytes(), opts, &mut require_lease)
                    .await
                {
                    Ok(page) => page,
                    Err(StoreError::Compacted { .. })
                        if at.is_none() && fresh_retries < FRESH_LIST_RETRIES =>
                    {
                        fresh_retries += 1;
                        continue 'fresh;
                    }
                    Err(e) => {
                        return Err(list_page_error_def(
                            ops.def,
                            &e,
                            is_continuation,
                            start_from.as_deref(),
                            &prefix,
                        ));
                    }
                };
                pinned = Some(page.rev);
                let ListPage {
                    entries,
                    continue_after,
                    remaining_item_count,
                    ..
                } = page;
                let page_len = entries.len();
                let mut last_key = None;
                for (i, e) in entries.into_iter().enumerate() {
                    let Some(raw_item) =
                        RawProtoItem::try_from_entry(e.value, e.mod_rev, api_version, kind)
                    else {
                        return Ok(None);
                    };
                    items.push(raw_item);
                    if limit > 0 && items.len() >= limit {
                        if i + 1 < page_len || continue_after.is_some() {
                            cont = Some(rel_key(&e.key, &prefix));
                            remaining = remaining_item_count.map(|rem| {
                                rem.saturating_add(page_len.saturating_sub(i + 1) as u64)
                            });
                        }
                        last_key = Some(e.key);
                        break;
                    }
                    last_key = Some(e.key);
                }
                if cont.is_some() || continue_after.is_none() || (limit > 0 && items.len() >= limit)
                {
                    break;
                }
                cursor = continue_after
                    .as_deref()
                    .or(last_key.as_deref())
                    .map(advance_cursor);
            }
            break 'fresh (pinned, cont, remaining, items);
        };

        let meta = self.finish_list_meta(
            pinned,
            cont,
            remaining,
            &crate::selector::Selectors::default(),
            true,
        );
        let meta_len = rk_wire::encode_protobuf_body_len(&meta).map_err(|e| ApiError::wire(&e))?;
        let mut body_len = protobuf_len_field_size(1, meta_len);
        for item in &items {
            body_len = body_len.saturating_add(protobuf_len_field_size(2, item.body_len));
        }

        let (meta, items) = if c.stream_body {
            match crate::list_stream::try_stream_raw_proto(
                ops,
                meta,
                meta_len,
                body_len,
                items,
                n,
                c.req.accept_encoding,
                c.req.accept,
                c.req.method == Method::Head,
            )? {
                crate::list_stream::StreamOrFallback::Reply(r) => return Ok(Some(r)),
                crate::list_stream::StreamOrFallback::Fallback(v) => v,
            }
        } else {
            (meta, items)
        };

        encode_raw_proto_list_buffered(
            ops,
            &meta,
            meta_len,
            body_len,
            &items,
            n,
            c.req.accept_encoding,
        )
        .map(Some)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use crate::erased::kind_ops_of;
    use crate::kind::ApiKind as _;
    use crate::rest::{RestRequest, encode_msg, negotiate};
    use rk_api_core::{ConfigMap, ConfigMapList, Container, Pod, PodList};
    use rk_api_meta::{ObjectMeta, TypeMeta};
    use rk_client_api::Identity;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::{BatchOp, BatchTxnRequest};
    use rk_wire::{DecodeOptions, EndpointKind};

    const PB: &str = "application/vnd.kubernetes.protobuf";
    const JSON: &str = "application/json";

    fn admin() -> Identity {
        Identity::new("system:admin").with_group("system:masters")
    }

    fn pb_req<'a>(id: &'a Identity, target: &'a str, accept_encoding: &'a str) -> RestRequest<'a> {
        RestRequest {
            method: Method::Get,
            target,
            accept: PB,
            content_type: "",
            body: &[],
            identity: id,
            user_agent: "raw-proto-test",
            raw_items: false,
            if_none_match: "",
            accept_encoding,
        }
    }

    async fn collect_reply(reply: RestReply) -> (u16, Vec<u8>, Option<String>, bool, bool) {
        match reply {
            RestReply::Response(r) => {
                let ce = r
                    .headers
                    .iter()
                    .find(|(k, _)| *k == "Content-Encoding")
                    .map(|(_, v)| v.clone());
                let is_shared = r.shared_body.is_some();
                let body = r.shared_body.map_or(r.body, |b| b.to_vec());
                (r.code, body, ce, is_shared, false)
            }
            RestReply::Stream(mut s) => {
                let ce = s
                    .headers
                    .iter()
                    .find(|(k, _)| *k == "Content-Encoding")
                    .map(|(_, v)| v.clone());
                let mut out = Vec::new();
                while let Some(chunk) = s.body.recv().await {
                    out.extend_from_slice(&chunk.expect("stream chunk"));
                }
                (s.code, out, ce, false, true)
            }
            RestReply::Watch(_) | RestReply::List(_) => panic!("unexpected reply"),
        }
    }

    #[test]
    fn try_encode_get_splices_and_uses_shared_body_when_rv_matches() {
        let ops = kind_ops_of::<ConfigMap>();
        let n = negotiate(PB, EndpointKind::Get).unwrap();
        let rev = Revision(1_000_000_000_042);

        let mut cm = ConfigMap {
            type_meta: TypeMeta::new("v1", "ConfigMap"),
            metadata: ObjectMeta {
                name: "cm-0".into(),
                namespace: "default".into(),
                ..ObjectMeta::default()
            },
            data: Some([("a".into(), "1".into())].into()),
            ..ConfigMap::default()
        };
        let mut stored_empty_rv = Vec::new();
        rk_wire::encode_protobuf(&cm, &mut stored_empty_rv).unwrap();

        let Some(RestReply::Response(spliced)) =
            try_encode_raw_proto_get(ops, n, &Bytes::from(stored_empty_rv), rev)
        else {
            panic!("expected spliced response");
        };
        assert_eq!(spliced.code, 200);
        assert!(spliced.shared_body.is_none());
        assert_eq!(spliced.resource_version, "1000000000042");

        cm.metadata.resource_version = "1000000000042".into();
        let expected = encode_msg(&cm, WireFormat::Protobuf, false).unwrap();
        assert_eq!(spliced.body, expected);

        // When stored RV already equals mod_rev, return zero-copy shared_body.
        let stored_same_rv = Bytes::from(expected);
        let Some(RestReply::Response(zero_copy)) =
            try_encode_raw_proto_get(ops, n, &stored_same_rv, rev)
        else {
            panic!("expected zero-copy response");
        };
        assert!(zero_copy.body.is_empty());
        assert_eq!(
            zero_copy.shared_body.as_deref(),
            Some(stored_same_rv.as_ref())
        );

        // Non-fixed-width revision and non-canonical bytes return None.
        assert!(try_encode_raw_proto_get(ops, n, &stored_same_rv, Revision(7)).is_none());
        assert!(try_encode_raw_proto_get(ops, n, &Bytes::from_static(b"{}"), rev).is_none());
        let wrong_kind = kind_ops_of::<Pod>();
        assert!(try_encode_raw_proto_get(wrong_kind, n, &stored_same_rv, rev).is_none());
    }

    #[tokio::test]
    async fn get_and_list_raw_proto_match_typed_decode() {
        let id = admin();
        let api = ApiPipeline::new(MvccCacher::new());
        let cm_ops = kind_ops_of::<ConfigMap>();

        // 1. Empty list parity.
        let (code, body, ce, _, _) = collect_reply(
            api.handle(&pb_req(&id, "/api/v1/namespaces/default/configmaps", ""))
                .await,
        )
        .await;
        assert_eq!(code, 200);
        assert!(ce.is_none());
        let (meta, _) = api
            .list_erased(cm_ops, "default", &ListParams::default())
            .await
            .unwrap();
        let empty_expected = encode_msg(
            &ConfigMap::new_list(meta, Vec::new()),
            WireFormat::Protobuf,
            false,
        )
        .unwrap();
        assert_eq!(body, empty_expected);

        // 2. Seed 80 ConfigMaps (above STREAM_LIST_MIN_ITEMS = 64) with 2 KiB payloads
        //    so both buffered compression and streaming are exercised.
        let payload = "v".repeat(2048);
        for i in 0..80usize {
            let mut cm = ConfigMap {
                type_meta: TypeMeta::new("v1", "ConfigMap"),
                metadata: ObjectMeta {
                    name: format!("cm-{i:03}"),
                    namespace: "default".into(),
                    ..ObjectMeta::default()
                },
                data: Some([("k".into(), payload.clone())].into()),
                ..ConfigMap::default()
            };
            cm.stamp_type_meta();
            let raw = encode_msg(&cm, WireFormat::Json, false).unwrap();
            let r = api
                .handle(&RestRequest {
                    method: Method::Post,
                    target: "/api/v1/namespaces/default/configmaps",
                    accept: JSON,
                    content_type: JSON,
                    body: &raw,
                    identity: &id,
                    user_agent: "raw-proto-test",
                    raw_items: false,
                    if_none_match: "",
                    accept_encoding: "",
                })
                .await;
            let (st, _, _, _, _) = collect_reply(r).await;
            assert_eq!(st, 201);
        }

        // 3. Seed 3 Pods via API POST and check GET + LIST parity.
        for i in 0..3usize {
            let mut pod = Pod {
                type_meta: TypeMeta::new("v1", "Pod"),
                metadata: ObjectMeta {
                    name: format!("pod-{i}"),
                    namespace: "default".into(),
                    ..ObjectMeta::default()
                },
                ..Pod::default()
            };
            pod.spec.containers = Some(vec![Container {
                name: "c".into(),
                image: "busybox:1.36".into(),
                ..Container::default()
            }]);
            let raw = encode_msg(&pod, WireFormat::Json, false).unwrap();
            let (st, _, _, _, _) = collect_reply(
                api.handle(&RestRequest {
                    method: Method::Post,
                    target: "/api/v1/namespaces/default/pods",
                    accept: JSON,
                    content_type: JSON,
                    body: &raw,
                    identity: &id,
                    user_agent: "raw-proto-test",
                    raw_items: false,
                    if_none_match: "",
                    accept_encoding: "",
                })
                .await,
            )
            .await;
            assert_eq!(st, 201);
        }
        let (_, mut pod_obj) = api.fetch_obj::<Pod>("default", "pod-0").await.unwrap();
        pod_obj.stamp_type_meta();
        let expected_pod_pb = encode_msg(&pod_obj, WireFormat::Protobuf, false).unwrap();
        let (st, got_pod_pb, _, _, _) = collect_reply(
            api.handle(&pb_req(&id, "/api/v1/namespaces/default/pods/pod-0", ""))
                .await,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(got_pod_pb, expected_pod_pb);

        // 4. Buffered identity, buffered zstd, streamed identity, streamed zstd LIST parity.
        let (meta_all, items_all) = api
            .list::<ConfigMap>("default", &ListParams::default())
            .await
            .unwrap();
        let expected_list = encode_msg(
            &ConfigMap::new_list(meta_all, items_all),
            WireFormat::Protobuf,
            false,
        )
        .unwrap();
        for (stream, ae, want_ce) in [
            (false, "", None),
            (false, "zstd", Some("zstd")),
            (true, "identity", None),
            (true, "zstd", Some("zstd")),
        ] {
            let req = pb_req(&id, "/api/v1/namespaces/default/configmaps", ae);
            let reply = if stream {
                api.handle_with_method_shared("GET", &req).await
            } else {
                api.handle(&req).await
            };
            let (st, body, ce, _, was_stream) = collect_reply(reply).await;
            assert_eq!(st, 200);
            assert_eq!(was_stream, stream, "stream={stream} ae={ae}");
            assert_eq!(ce.as_deref(), want_ce, "stream={stream} ae={ae}");
            let decoded = match ce.as_deref() {
                None => body,
                Some("zstd") => zstd::stream::decode_all(body.as_slice()).unwrap(),
                Some(other) => panic!("unexpected ce {other}"),
            };
            assert_eq!(decoded, expected_list, "stream={stream} ae={ae}");
        }

        // 5. Paginated LIST (`limit=10` + `continue`) parity across all pages.
        let mut cont = String::new();
        let mut seen = 0usize;
        loop {
            let url = if cont.is_empty() {
                "/api/v1/namespaces/default/configmaps?limit=10".to_owned()
            } else {
                format!("/api/v1/namespaces/default/configmaps?limit=10&continue={cont}")
            };
            let (st, body, _, _, _) = collect_reply(api.handle(&pb_req(&id, &url, "")).await).await;
            assert_eq!(st, 200);
            let page: ConfigMapList =
                rk_wire::decode_protobuf(&body, &DecodeOptions::default()).unwrap();
            let lp = ListParams {
                limit: 10,
                continue_token: cont.clone(),
                ..ListParams::default()
            };
            let (emeta, eitems) = api.list::<ConfigMap>("default", &lp).await.unwrap();
            let expected_page = encode_msg(
                &ConfigMap::new_list(emeta, eitems),
                WireFormat::Protobuf,
                false,
            )
            .unwrap();
            assert_eq!(body, expected_page);
            seen += page.items.map_or(0, |v| v.len());
            if page.metadata.continue_.is_empty() {
                break;
            }
            cont = page.metadata.continue_;
        }
        assert_eq!(seen, 80);

        // 6. Fallback when a stored entry is non-canonical k8s\0 protobuf
        //    (missing trailing `1a 00 22 00` fields — valid protobuf, rejected
        //    by `locate_protobuf_rv`).
        let fallback_cm = ConfigMap {
            type_meta: TypeMeta::new("v1", "ConfigMap"),
            metadata: ObjectMeta {
                name: "cm-noncanon".into(),
                namespace: "default".into(),
                ..ObjectMeta::default()
            },
            data: Some([("x".into(), "y".into())].into()),
            ..ConfigMap::default()
        };
        let mut non_canon = encode_msg(&fallback_cm, WireFormat::Protobuf, false).unwrap();
        non_canon.truncate(non_canon.len() - 4);
        assert!(locate_protobuf_rv(&non_canon, "v1", "ConfigMap").is_none());
        api.store()
            .batch_txn(BatchTxnRequest::new(vec![BatchOp::put(
                Bytes::from_static(b"/registry/configmaps/default/cm-noncanon"),
                Bytes::from(non_canon),
            )]))
            .await
            .unwrap();
        let (st, get_body, _, _, _) = collect_reply(
            api.handle(&pb_req(
                &id,
                "/api/v1/namespaces/default/configmaps/cm-noncanon",
                "",
            ))
            .await,
        )
        .await;
        assert_eq!(st, 200);
        let decoded_cm: ConfigMap =
            rk_wire::decode_protobuf(&get_body, &DecodeOptions::default()).unwrap();
        assert_eq!(decoded_cm.metadata.name, "cm-noncanon");
        assert!(!decoded_cm.metadata.resource_version.is_empty());

        let (st, list_body, _, _, _) = collect_reply(
            api.handle(&pb_req(&id, "/api/v1/namespaces/default/configmaps", ""))
                .await,
        )
        .await;
        assert_eq!(st, 200);
        let decoded_list: ConfigMapList =
            rk_wire::decode_protobuf(&list_body, &DecodeOptions::default()).unwrap();
        assert_eq!(decoded_list.items.unwrap().len(), 81);

        // Sanity-check PodList decode too.
        let (st, pod_list_body, _, _, _) = collect_reply(
            api.handle(&pb_req(&id, "/api/v1/namespaces/default/pods", ""))
                .await,
        )
        .await;
        assert_eq!(st, 200);
        let decoded_pods: PodList =
            rk_wire::decode_protobuf(&pod_list_body, &DecodeOptions::default()).unwrap();
        assert_eq!(decoded_pods.items.unwrap().len(), 3);
    }
}
