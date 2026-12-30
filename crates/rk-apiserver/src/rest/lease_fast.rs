//! Steady-state kubelet `Lease` heartbeat MergePatch fast path.
//!
//! Handles exact `{"metadata":{"resourceVersion":"..."},"spec":{"renewTime":"..."}}`
//! MergePatches directly on the typed [`rk_api_coordination::Lease`] without
//! JSON-encoding the live Lease, parsing a `DynDoc`, touching `patch::SERVED`,
//! or re-decoding canonical JSON. Any non-matching shape falls back unchanged
//! to the generic MergePatch path.

use rk_api_meta::MicroTime;
use rk_store_api::KvStore;
use rk_wire::Negotiated;

use super::{Call, RestReply, check_apply_rv, patch_decode_invalid};
use crate::erased::{ErasedObj, KindOps};
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{
    ApiPipeline, PatchRetry, UpdateMode, rv_string, unconditional_update_invalid_def,
};

/// Parses a steady-state kubelet Lease heartbeat MergePatch of the exact shape
/// `{"metadata":{"resourceVersion":"<rv>"},"spec":{"renewTime":"<microtime>"}}`
/// (or without `metadata`). Returns `None` on any unknown/duplicate key, escape
/// sequence, null, zero time, or non-matching shape so callers fall back to the
/// full `DynDoc` / `rk_ssa` merge-patch path.
pub(super) fn parse_lease_renew_merge_patch(body: &[u8]) -> Option<(Option<&str>, MicroTime)> {
    fn skip_ws(s: &[u8], mut i: usize) -> usize {
        while let Some(&b) = s.get(i) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            } else {
                break;
            }
        }
        i
    }
    fn parse_plain_str(s: &[u8], i: usize) -> Option<(&str, usize)> {
        if s.get(i) != Some(&b'"') {
            return None;
        }
        let start = i + 1;
        let mut j = start;
        while let Some(&b) = s.get(j) {
            if b == b'"' {
                let raw = s.get(start..j)?;
                let text = core::str::from_utf8(raw).ok()?;
                return Some((text, j + 1));
            }
            if b == b'\\' || b < 0x20 {
                return None;
            }
            j += 1;
        }
        None
    }
    fn expect_byte(s: &[u8], i: usize, want: u8) -> Option<usize> {
        let i = skip_ws(s, i);
        (s.get(i) == Some(&want)).then_some(i + 1)
    }
    fn parse_single_str_field<'a>(
        s: &'a [u8],
        i: usize,
        want_key: &str,
    ) -> Option<(&'a str, usize)> {
        let i = expect_byte(s, i, b'{')?;
        let i = skip_ws(s, i);
        let (key, i) = parse_plain_str(s, i)?;
        if key != want_key {
            return None;
        }
        let i = expect_byte(s, i, b':')?;
        let i = skip_ws(s, i);
        let (val, i) = parse_plain_str(s, i)?;
        let i = expect_byte(s, i, b'}')?;
        Some((val, i))
    }

    let mut i = expect_byte(body, 0, b'{')?;
    let mut rv: Option<&str> = None;
    let mut renew: Option<MicroTime> = None;
    let mut first = true;
    loop {
        i = skip_ws(body, i);
        if body.get(i) == Some(&b'}') {
            i += 1;
            break;
        }
        if !first {
            i = expect_byte(body, i, b',')?;
            i = skip_ws(body, i);
        }
        first = false;
        let (key, next) = parse_plain_str(body, i)?;
        i = expect_byte(body, next, b':')?;
        match key {
            "metadata" => {
                if rv.is_some() {
                    return None;
                }
                let (v, next) = parse_single_str_field(body, i, "resourceVersion")?;
                if v.is_empty() {
                    return None;
                }
                rv = Some(v);
                i = next;
            }
            "spec" => {
                if renew.is_some() {
                    return None;
                }
                let (v, next) = parse_single_str_field(body, i, "renewTime")?;
                let mt = MicroTime::parse(v).ok()?;
                if mt.is_zero() {
                    return None;
                }
                renew = Some(mt);
                i = next;
            }
            _ => return None,
        }
    }
    i = skip_ws(body, i);
    if i != body.len() {
        return None;
    }
    Some((rv, renew?))
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    pub(super) async fn lease_renew_merge_patch_reply(
        &self,
        ops: &'static KindOps,
        c: &Call<'_, '_>,
        ns: &str,
        n: Negotiated,
        patched_rv_opt: Option<&str>,
        renew_time: MicroTime,
    ) -> ApiResult<RestReply> {
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, mut cur) = self.fetch_obj_erased(ops, ns, c.name()).await?;
            cur.stamp_type_meta();
            let read_rev = entry.mod_rev;
            let mut next_lease = cur.downcast_ref::<rk_api_coordination::Lease>().clone();
            next_lease.spec.renew_time = Some(renew_time);
            let patched_rv =
                patched_rv_opt.unwrap_or(next_lease.metadata.resource_version.as_str());
            let pinned = check_apply_rv(ops.qr(), c.name(), Some(patched_rv), read_rev)?;
            if !pinned && !ops.def.unconditional_update {
                return Err(unconditional_update_invalid_def(ops.def, c.name()));
            }
            next_lease.metadata.resource_version = rv_string(read_rev);
            let mut new = ErasedObj::new(next_lease);
            new.apply_defaults();
            if let Err(e) = new.check_incoming() {
                return Err(patch_decode_invalid(c.req.body, e));
            }
            match self
                .update_with_warnings_live_erased(
                    ops,
                    ns,
                    c.name(),
                    new,
                    UpdateMode::Main,
                    &c.write_opts(),
                    None,
                )
                .await
            {
                Err(e) if e.code() == 409 && e.is_storage_race() => {}
                Err(e) => return Err(e),
                Ok((out, _, strategy_warnings)) => {
                    return self.object_reply_erased(ops, c, n, 200, &*out, strategy_warnings);
                }
            }
        }
        Err(ApiError::patch_retry_timeout())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use rk_client_api::Identity;
    use rk_wire::Method;
    use serde_json::Value;

    use super::*;
    use crate::rest::RestRequest;

    #[test]
    fn parse_lease_renew_merge_patch_accepts_only_exact_heartbeat_shape() {
        let t = MicroTime::parse("2026-12-29T18:45:00.123456Z").unwrap();
        assert_eq!(
            parse_lease_renew_merge_patch(
                br#"{"metadata":{"resourceVersion":"42"},"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}}"#
            ),
            Some((Some("42"), t))
        );
        assert_eq!(
            parse_lease_renew_merge_patch(
                br#" { "spec" : { "renewTime" : "2026-12-29T18:45:00.123456Z" } } "#
            ),
            Some((None, t))
        );
        for non_fast in [
            br#"{"metadata":{"resourceVersion":"42","labels":{"a":"b"}},"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}}"#.as_slice(),
            br#"{"spec":{"holderIdentity":"n1","renewTime":"2026-12-29T18:45:00.123456Z"}}"#,
            br#"{"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"},"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}}"#,
            br#"{"spec":{"renewTime":null}}"#,
            br#"{"spec":{"renewTime":"0001-01-01T00:00:00.000000Z"}}"#,
            br#"{"spec":{"renewTime":"not-a-time"}}"#,
            br#"{"metadata":{"resourceVersion":""},"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}}"#,
            br#"{"metadata":{"resourceVersion":"4\u0032"},"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}}"#,
            br#"{"metadata":{"resourceVersion":"42"}}"#,
            br#"{"spec":{"renewTime":"2026-12-29T18:45:00.123456Z"}} extra"#,
        ] {
            assert_eq!(
                parse_lease_renew_merge_patch(non_fast),
                None,
                "must fall back for {:?}",
                core::str::from_utf8(non_fast)
            );
        }
    }

    const COLLECTION: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";
    type Pipe = ApiPipeline<rk_mvcc_cacher::MvccCacher>;

    async fn request(pipe: &Pipe, method: Method, target: &str, body: &[u8], status: u16) -> Value {
        let content_type = if matches!(method, Method::Patch) {
            "application/merge-patch+json"
        } else {
            "application/json"
        };
        let reply = pipe
            .handle(&RestRequest {
                method,
                target,
                accept: "application/json",
                content_type,
                body,
                identity: &Identity::new("system:node:node-1"),
                user_agent: "kubelet/v1.37",
                raw_items: false,
                if_none_match: "",
                accept_encoding: "",
            })
            .await;
        let RestReply::Response(r) = reply else {
            panic!("expected response");
        };
        let value: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(r.code, status, "{method:?} {target} returned {value}");
        value
    }

    fn semantics(mut lease: Value) -> Value {
        let metadata = lease["metadata"].as_object_mut().unwrap();
        for key in ["resourceVersion", "uid", "creationTimestamp"] {
            metadata.remove(key);
        }
        for entry in metadata["managedFields"].as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("time");
        }
        lease
    }

    async fn heartbeat_sequence(escaped: bool) -> Vec<Value> {
        let pipe = Pipe::new(rk_mvcc_cacher::MvccCacher::new());
        let create_body = br#"{"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"node-1","labels":{"zone":"west"},"namespace":"kube-node-lease"},"spec":{"holderIdentity":"node-1","leaseDurationSeconds":40,"acquireTime":"2026-12-29T18:00:00.000000Z","renewTime":"2026-12-29T18:00:00.000000Z"}}"#;
        let initial = request(
            &pipe,
            Method::Post,
            &format!("{COLLECTION}?fieldManager=kubelet"),
            create_body,
            201,
        )
        .await;
        let object = format!("{COLLECTION}/node-1");
        let patch = format!("{object}?fieldManager=kubelet");
        let rv = initial["metadata"]["resourceVersion"].as_str().unwrap();
        let pinned_time = "2026-12-29T18:00:10.500000Z";
        let next_time = "2026-12-29T18:00:20.500000Z";
        let dry_time = "2026-12-29T18:00:30.500000Z";
        let heartbeat = |version: Option<&str>, time: &str| {
            let mut value = serde_json::json!({"spec": {"renewTime": time}});
            if let Some(version) = version {
                value["metadata"] = serde_json::json!({"resourceVersion": version});
            }
            let mut body = value.to_string();
            if escaped {
                body = body.replace("renewTime", r"renew\u0054ime");
            }
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), value);
            // This parser gates dispatch for main-resource Lease MergePatch.
            let parsed = parse_lease_renew_merge_patch(body.as_bytes());
            assert_eq!(
                parsed,
                (!escaped).then(|| (version, MicroTime::parse(time).unwrap()))
            );
            body
        };

        let pinned_body = heartbeat(Some(rv), pinned_time);
        let pinned = request(&pipe, Method::Patch, &patch, pinned_body.as_bytes(), 200).await;
        assert_ne!(pinned["metadata"]["resourceVersion"], rv);
        let next = request(
            &pipe,
            Method::Patch,
            &patch,
            heartbeat(None, next_time).as_bytes(),
            200,
        )
        .await;
        assert_ne!(
            next["metadata"]["resourceVersion"],
            pinned["metadata"]["resourceVersion"]
        );

        // Replaying the original pin must not roll back the later heartbeat.
        let conflict = request(&pipe, Method::Patch, &patch, pinned_body.as_bytes(), 409).await;
        assert_eq!(conflict["reason"], "Conflict");
        let stored = request(&pipe, Method::Get, &object, b"", 200).await;
        assert_eq!(stored, next);
        let dry = request(
            &pipe,
            Method::Patch,
            &format!("{patch}&dryRun=All"),
            heartbeat(None, dry_time).as_bytes(),
            200,
        )
        .await;
        assert_eq!(request(&pipe, Method::Get, &object, b"", 200).await, stored);

        let mut expected = semantics(initial);
        assert_eq!(expected["metadata"]["labels"]["zone"], "west");
        assert_eq!(expected["spec"]["holderIdentity"], "node-1");
        assert_eq!(expected["spec"]["leaseDurationSeconds"], 40);
        let fields = expected["metadata"]["managedFields"].as_array().unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0]["manager"], "kubelet");
        let mut results = Vec::new();
        for (lease, time) in [(pinned, pinned_time), (next, next_time), (dry, dry_time)] {
            expected["spec"]["renewTime"] = time.into();
            let actual = semantics(lease);
            assert_eq!(actual, expected);
            results.push(actual);
        }
        results
    }

    #[tokio::test]
    async fn lease_renew_merge_patch_fast_path_matches_full_semantics() {
        let fast = heartbeat_sequence(false).await;
        let generic = heartbeat_sequence(true).await;
        assert_eq!(fast, generic);
    }
}
