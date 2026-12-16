//! Property-based tests for `rk-client-api` contracts.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use proptest::prelude::*;
use rk_api_meta::{GroupResource, Status};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientError, ClientErrorKind, ClientWatchEvent, CollectionRef, ContentFormat,
    DeletionPropagation, GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_NODES,
    GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_UNAUTHENTICATED, GroupVersionResource, Identity,
    MEDIA_TYPE_APPLY_YAML, NamespaceScope, ObjectRef, PatchType, RawObject, RequestContext,
    ResourceVersionMatch, RkClient, Subresource, TransportClient, USER_ANONYMOUS, WatchOptions,
    WatchStream,
};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("unexpected Pending"),
    }
}

fn valid_segment() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9._-]{0,24}".prop_filter("not dot traversal", |s| s != "." && s != "..")
}

fn valid_subresource_segment() -> impl Strategy<Value = String> {
    prop_oneof!["[a-z0-9]", "[a-z0-9][a-z0-9-]{0,22}[a-z0-9]",]
}

fn valid_watch_kep3157_tuple()
-> impl Strategy<Value = (Option<bool>, bool, Option<ResourceVersionMatch>)> {
    prop_oneof![
        any::<bool>().prop_map(|bm| (None, bm, None)),
        (any::<bool>(), any::<bool>()).prop_map(|(initial, bm)| (
            Some(initial),
            bm,
            Some(ResourceVersionMatch::NotOlderThan),
        )),
    ]
}

proptest! {
    #[test]
    fn subresource_valid_roundtrips(seg in valid_subresource_segment()) {
        let parsed = Subresource::parse(&seg).expect("valid segment must parse");
        prop_assert_eq!(&Subresource::custom(&seg).expect("custom matches parse"), &parsed);
        prop_assert_eq!(parsed.as_str(), seg.as_str());
        prop_assert_eq!(parsed.to_string(), seg);
        prop_assert!(parsed.validate().is_ok());

        let reparsed: Subresource = parsed.to_string().parse().expect("display must reparse");
        prop_assert_eq!(reparsed, parsed);
    }

    #[test]
    fn subresource_rejects_traversal_and_delimiters(
        prefix in "[a-z0-9]{0,8}",
        bad in prop_oneof![
            Just("/"),
            Just("\\"),
            Just(".."),
            Just("."),
            Just("?"),
            Just("#"),
            Just("%"),
            Just(" "),
            Just("\n"),
            Just("\0"),
            Just("\t"),
            Just("_"),
            Just("A"),
        ],
        suffix in "[a-z0-9]{0,8}",
    ) {
        let candidate = format!("{prefix}{bad}{suffix}");
        let err = Subresource::parse(&candidate).expect_err("invalid segment must fail");
        prop_assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

        let direct = Subresource::Custom(candidate);
        let err2 = direct.validate().expect_err("direct Custom must also fail validate");
        prop_assert_eq!(err2.kind(), ClientErrorKind::InvalidArgument);
    }

    #[test]
    fn subresource_never_panics_on_arbitrary_utf8(raw in ".*") {
        if let Ok(parsed) = Subresource::parse(&raw) {
            prop_assert_eq!(parsed.as_str(), raw.as_str());
            prop_assert!(!raw.is_empty());
            prop_assert!(!raw.contains('/'));
            prop_assert!(!raw.contains('\\'));
            prop_assert!(!raw.contains('.'));
            prop_assert!(!raw.contains('?'));
            prop_assert!(!raw.contains('#'));
            prop_assert!(!raw.contains('%'));
        }
    }

    #[test]
    fn api_paths_canonical_and_injection_free(
        group in prop_oneof![Just(String::new()), valid_segment()],
        version in valid_segment(),
        resource in valid_segment(),
        namespace in prop_oneof![Just(None), valid_segment().prop_map(Some)],
        name in valid_segment(),
        sub in valid_subresource_segment(),
    ) {
        let gvr = GroupVersionResource::new(group.clone(), version, resource);
        let scope = match &namespace {
            None => NamespaceScope::Cluster,
            Some(ns) => NamespaceScope::Namespaced(ns.clone()),
        };

        let col = CollectionRef::new(gvr.clone(), scope.clone());
        let col_path = col.api_path().expect("valid collection path");
        if group.is_empty() {
            prop_assert!(col_path.starts_with("/api/"));
            prop_assert!(!col_path.starts_with("/apis/"));
        } else {
            prop_assert!(col_path.starts_with("/apis/"));
        }

        let obj = ObjectRef::new(gvr, scope, name.clone());
        let obj_path = obj.api_path().expect("valid object path");
        prop_assert_eq!(obj_path.as_str(), format!("{col_path}/{name}"));

        let parsed_sub = Subresource::parse(&sub).expect("valid sub");
        let sub_path = obj.subresource_path(&parsed_sub).expect("valid sub path");
        prop_assert_eq!(sub_path.as_str(), format!("{obj_path}/{sub}"));

        // No double slashes, query strings, fragments, or parent traversals.
        prop_assert!(!sub_path.contains("//"));
        prop_assert!(!sub_path.contains('?'));
        prop_assert!(!sub_path.contains('#'));
        prop_assert!(!sub_path.split('/').any(|s| s == "." || s == ".."));
    }

    #[test]
    fn api_paths_reject_bad_segments(
        bad in prop_oneof![
            Just(String::new()),
            Just(".".to_owned()),
            Just("..".to_owned()),
            Just("a/b".to_owned()),
            Just("a\\b".to_owned()),
            Just("a?b=1".to_owned()),
            Just("a#frag".to_owned()),
            Just("a%2fb".to_owned()),
            Just("a b".to_owned()),
            Just("a\nb".to_owned()),
            Just("a\0b".to_owned()),
        ]
    ) {
        let bad_ver = CollectionRef::cluster(GroupVersionResource::new("", bad.clone(), "pods"));
        prop_assert!(bad_ver.api_path().is_err());

        let bad_res = CollectionRef::cluster(GroupVersionResource::new("", "v1", bad.clone()));
        prop_assert!(bad_res.api_path().is_err());

        let bad_ns = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), bad.clone());
        prop_assert!(bad_ns.api_path().is_err());

        let bad_name = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", bad);
        prop_assert!(bad_name.api_path().is_err());
    }

    #[test]
    fn identity_node_and_service_account_roundtrips(
        node in "[a-z0-9][a-z0-9.-]{0,30}",
        ns in "[a-z0-9][a-z0-9-]{0,20}",
        sa in "[a-z0-9][a-z0-9-]{0,20}",
    ) {
        let node_id = Identity::node(&node).expect("valid node name");
        prop_assert_eq!(node_id.node_name(), Some(node.as_str()));
        prop_assert!(node_id.in_group(GROUP_SYSTEM_NODES));
        prop_assert!(node_id.in_group(GROUP_SYSTEM_AUTHENTICATED));
        prop_assert!(!node_id.is_anonymous());

        let sa_id = Identity::service_account(&ns, &sa).expect("valid service account");
        prop_assert_eq!(sa_id.service_account_parts(), Some((ns.as_str(), sa.as_str())));
        prop_assert!(sa_id.in_group(GROUP_SYSTEM_SERVICE_ACCOUNTS));
        let ns_group = format!("system:serviceaccounts:{ns}");
        prop_assert!(sa_id.in_group(&ns_group));
        prop_assert!(sa_id.in_group(GROUP_SYSTEM_AUTHENTICATED));

        let anon = Identity::anonymous();
        prop_assert!(anon.is_anonymous());
        prop_assert_eq!(anon.username.as_str(), USER_ANONYMOUS);
        prop_assert!(anon.in_group(GROUP_SYSTEM_UNAUTHENTICATED));
    }

    #[test]
    fn status_to_client_error_classification_roundtrips(
        resource in valid_segment(),
        name in valid_segment(),
        retry_after in 0i32..3600i32,
        msg in "[a-zA-Z0-9 _.-]{1,40}",
    ) {
        let gr = GroupResource::new("apps", &resource);

        let nf = ClientError::from_status(Status::not_found(gr, &name));
        prop_assert!(nf.is_not_found());
        prop_assert_eq!(nf.status_code(), Some(404));
        prop_assert_eq!(nf.kind(), ClientErrorKind::ApiStatus);

        let cf = ClientError::from_status(Status::conflict(gr, &name, &msg));
        prop_assert!(cf.is_conflict());
        prop_assert!(!cf.is_already_exists());
        prop_assert_eq!(cf.status_code(), Some(409));

        let ae = ClientError::from_status(Status::already_exists(gr, &name));
        prop_assert!(ae.is_already_exists());
        prop_assert!(!ae.is_conflict());
        prop_assert_eq!(ae.status_code(), Some(409));

        let exp = ClientError::from_status(Status::expired(&msg));
        prop_assert!(exp.is_gone());
        prop_assert!(exp.is_resource_expired());
        prop_assert_eq!(exp.status_code(), Some(410));

        let tmr = ClientError::from_status(Status::too_many_requests(&msg, retry_after));
        prop_assert!(tmr.is_too_many_requests());
        prop_assert!(tmr.is_retryable());
        if retry_after > 0 {
            prop_assert_eq!(tmr.retry_after_seconds(), Some(u32::try_from(retry_after).unwrap()));
        } else {
            prop_assert_eq!(tmr.retry_after_seconds(), None);
        }
    }

    #[test]
    fn watch_options_list_options_roundtrip(
        label_sel in "[a-z0-9=,-]{0,20}",
        field_sel in "[a-z0-9.=,-]{0,20}",
        rv in "[0-9]{0,13}",
        (initial, bookmarks, rv_match) in valid_watch_kep3157_tuple(),
        timeout in prop_oneof![Just(None), (0i64..600i64).prop_map(Some)],
    ) {
        let mut opts = WatchOptions {
            label_selector: label_sel,
            field_selector: field_sel,
            resource_version: rv,
            resource_version_match: rv_match,
            timeout_seconds: timeout,
            allow_watch_bookmarks: bookmarks,
            send_initial_events: initial,
            shard_selector: String::new(),
        };
        prop_assert!(opts.validate().is_ok());
        let list_opts = opts.to_list_options();
        prop_assert!(list_opts.watch);
        let back = WatchOptions::from_list_options(&list_opts).expect("roundtrip");
        prop_assert_eq!(&back, &opts);
        opts.shard_selector = "shard=0".to_owned();
        prop_assert_eq!(
            WatchOptions::from_list_options(&opts.to_list_options()).expect("with shard"),
            opts
        );
    }

    #[test]
    fn watch_stream_and_transport_client_preserve_event_order(
        use_remote in any::<bool>(),
        payloads in prop::collection::vec("[a-z0-9_-]{1,16}", 0..12),
    ) {
        let lb = MockClient::new();
        let rm = MockClient::new();
        let (handle, stream) = MockWatchStream::pair();
        if use_remote {
            rm.enqueue_watch(stream);
        } else {
            lb.enqueue_watch(stream);
        }

        let client = if use_remote {
            TransportClient::Remote(rm.clone())
        } else {
            TransportClient::Loopback(lb.clone())
        };

        let ctx = RequestContext::new(Identity::kube_proxy());
        let col = CollectionRef::cluster(GroupVersionResource::core_v1("services"));
        let mut watch = block_on_ready(client.watch(&ctx, &col, &WatchOptions::new()))
            .expect("open watch");

        for (idx, p) in payloads.iter().enumerate() {
            let raw = RawObject::new(ContentFormat::Protobuf, p.clone());
            let ev = match idx % 3 {
                0 => ClientWatchEvent::Added(raw),
                1 => ClientWatchEvent::Modified(raw),
                _ => ClientWatchEvent::Deleted(raw),
            };
            handle.push_event(ev);
        }
        handle.push_event(ClientWatchEvent::bookmark("1000000000099"));
        handle.close();

        let mut received = Vec::new();
        let mut saw_bookmark = false;
        while let Some(item) = block_on_ready(watch.next_event()) {
            match item.expect("ok event") {
                ClientWatchEvent::Added(r)
                | ClientWatchEvent::Modified(r)
                | ClientWatchEvent::Deleted(r) => {
                    received.push(String::from_utf8(r.into_bytes().to_vec()).unwrap());
                }
                ClientWatchEvent::Bookmark { resource_version, .. } => {
                    prop_assert_eq!(resource_version.as_str(), "1000000000099");
                    saw_bookmark = true;
                }
                ClientWatchEvent::Error(_) => panic!("unexpected error"),
            }
        }
        prop_assert_eq!(received, payloads);
        prop_assert!(saw_bookmark);
        // Only the active transport received the watch call.
        if use_remote {
            prop_assert_eq!(rm.recorded_calls().len(), 1);
            prop_assert_eq!(lb.recorded_calls().len(), 0);
        } else {
            prop_assert_eq!(lb.recorded_calls().len(), 1);
            prop_assert_eq!(rm.recorded_calls().len(), 0);
        }
    }
}

#[test]
fn content_format_and_patch_type_header_roundtrips() {
    for fmt in [
        ContentFormat::Protobuf,
        ContentFormat::Json,
        ContentFormat::Cbor,
    ] {
        let ct = fmt.content_type();
        assert_eq!(ContentFormat::from_content_type(ct).unwrap(), fmt);
        let with_param = format!("{ct}; charset=utf-8");
        assert_eq!(ContentFormat::from_content_type(&with_param).unwrap(), fmt);
    }
    assert!(ContentFormat::from_content_type("text/plain").is_err());
    assert!(ContentFormat::from_content_type(MEDIA_TYPE_APPLY_YAML).is_err());

    for pt in [
        PatchType::JsonPatch,
        PatchType::MergePatch,
        PatchType::StrategicMergePatch,
        PatchType::ServerSideApply,
    ] {
        let ct = pt.content_type();
        assert_eq!(PatchType::from_content_type(ct).unwrap(), pt);
    }
    assert_eq!(
        PatchType::from_content_type(MEDIA_TYPE_APPLY_YAML).unwrap(),
        PatchType::ServerSideApply
    );
    assert!(PatchType::from_content_type("application/json").is_err());

    for prop in [
        DeletionPropagation::Orphan,
        DeletionPropagation::Background,
        DeletionPropagation::Foreground,
    ] {
        assert_eq!(DeletionPropagation::parse(prop.as_str()).unwrap(), prop);
    }
    assert!(DeletionPropagation::parse("Immediate").is_err());
}
