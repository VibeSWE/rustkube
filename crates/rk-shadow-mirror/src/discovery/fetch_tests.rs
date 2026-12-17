//! Local HTTP/1.1 discovery server. A barrier makes serial legacy requests
//! impossible to satisfy without relying on relative timing measurements.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rk_client_remote::RemoteClientConfig;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Barrier;

use super::{DiscoveryFilter, ReadOnlySource, TargetClient, discover_source};

#[derive(Default)]
struct Counts {
    roots: AtomicUsize,
    versions: AtomicUsize,
}

fn aggregated(core: bool) -> Value {
    let items = if core {
        json!([])
    } else {
        json!([{"metadata":{"name":"example.io"},"versions":[
            {"version":"v2","freshness":"Current","resources":[
                {"resource":"widgets","scope":"Namespaced","responseKind":{"kind":"Widget"},
                 "verbs":["list","watch","create"],"subresources":[{"subresource":"status","verbs":["update"]}]}
            ]}
        ]}])
    };
    json!({"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","items":items})
}

async fn serve(aggregate: bool) -> (String, Arc<Counts>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let counts = Arc::new(Counts::default());
    let requests = Arc::clone(&counts);
    let barrier = Arc::new(Barrier::new(3));
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let counts = Arc::clone(&requests);
            let barrier = Arc::clone(&barrier);
            let service = service_fn(move |req: Request<Incoming>| {
                let counts = Arc::clone(&counts);
                let barrier = Arc::clone(&barrier);
                async move {
                    assert_eq!(req.method(), http::Method::GET);
                    let path = req.uri().path();
                    let mut status = 200;
                    let body = if matches!(path, "/api" | "/apis") {
                        let negotiated = req
                            .headers()
                            .get(http::header::ACCEPT)
                            .is_some_and(|a| a.to_str().unwrap().contains("APIGroupDiscoveryList"));
                        if negotiated {
                            counts.roots.fetch_add(1, Ordering::SeqCst);
                        }
                        if aggregate && negotiated {
                            aggregated(path == "/api")
                        } else if path == "/api" && negotiated {
                            status = 406;
                            json!({"kind":"Status","code":406,"reason":"NotAcceptable"})
                        } else if path == "/api" {
                            json!({"versions":["v1"]})
                        } else {
                            json!({"groups":[{"name":"example.io","preferredVersion":{"version":"v2"},
                                "versions":[{"version":"v1"},{"version":"v2"}]}]})
                        }
                    } else {
                        counts.versions.fetch_add(1, Ordering::SeqCst);
                        barrier.wait().await;
                        if path.ends_with("/v2") {
                            tokio::task::yield_now().await;
                        }
                        let name = if path == "/api/v1" {
                            "configmaps"
                        } else {
                            "widgets"
                        };
                        json!({"resources":[{"name":name,"namespaced":true,"verbs":["list","watch","create"]}]})
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .header(http::header::CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(body.to_string())))
                            .unwrap(),
                    )
                }
            });
            drop(tokio::spawn(async move {
                drop(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await,
                );
            }));
        }
    });
    (url, counts, server)
}

#[tokio::test]
async fn legacy_versions_overlap_and_preserve_preference_and_order() {
    let (url, counts, server) = serve(false).await;
    let source = ReadOnlySource::from_config(RemoteClientConfig::new(&url).unwrap()).unwrap();
    let filter = DiscoveryFilter::empty();
    let snapshot = tokio::time::timeout(Duration::from_secs(3), discover_source(&source, &filter))
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.failures.is_empty());
    assert_eq!(counts.roots.load(Ordering::SeqCst), 2);
    assert_eq!(counts.versions.load(Ordering::SeqCst), 3);
    assert_eq!(snapshot.resources.len(), 2);
    assert_eq!(snapshot.resources[0].gvr.resource, "configmaps");
    assert_eq!(snapshot.resources[1].gvr.resource, "widgets");
    assert_eq!(snapshot.resources[1].gvr.version, "v2");
    server.abort();
}

#[tokio::test]
async fn aggregated_source_and_target_need_only_the_roots() {
    let (url, counts, server) = serve(true).await;
    let source = ReadOnlySource::from_config(RemoteClientConfig::new(&url).unwrap()).unwrap();
    let target = TargetClient::from_config(RemoteClientConfig::new(&url).unwrap()).unwrap();
    let filter = DiscoveryFilter::empty();
    let snapshot = tokio::time::timeout(Duration::from_secs(3), discover_source(&source, &filter))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.resources.len(), 1);
    let widget = &snapshot.resources[0];
    assert_eq!(widget.kind, "Widget");
    assert!(widget.namespaced && widget.has_status);
    let served = tokio::time::timeout(Duration::from_secs(3), target.discover_served_gvrs(&filter))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(served, snapshot.gvr_set());
    assert_eq!(counts.roots.load(Ordering::SeqCst), 4);
    assert_eq!(counts.versions.load(Ordering::SeqCst), 0);
    server.abort();
}

#[test]
fn protobuf_keeps_status_and_refreshes_stale_versions() {
    use rk_wire::protobuf::{MAGIC, put_bytes};
    fn message(fields: &[(u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(tag, bytes) in fields {
            put_bytes(&mut out, tag, bytes);
        }
        out
    }

    let kind = message(&[(3, b"Widget")]);
    let status = message(&[(1, b"status"), (4, b"update")]);
    let resource = message(&[
        (1, b"widgets"),
        (2, &kind),
        (3, b"Namespaced"),
        (5, b"list"),
        (5, b"watch"),
        (5, b"create"),
        (8, &status),
    ]);
    let v2 = message(&[(1, b"v2"), (2, &resource), (3, b"Current")]);
    let stale = message(&[(1, b"v1"), (3, b"Stale")]);
    let metadata = message(&[(1, b"example.io")]);
    let group = message(&[(2, &v2), (2, &stale), (1, &metadata)]);
    let raw = message(&[(2, &group)]);
    let gvk = message(&[
        (1, b"apidiscovery.k8s.io/v2"),
        (2, b"APIGroupDiscoveryList"),
    ]);
    let mut envelope = MAGIC.to_vec();
    put_bytes(&mut envelope, 1, &gvk);
    put_bytes(&mut envelope, 2, &raw);

    let plan = super::aggregated::protobuf_root(&envelope, false).unwrap();
    assert_eq!(plan.versions.len(), 2);
    let (name, version, doc) = &plan.versions[0];
    assert_eq!(name, "example.io");
    assert_eq!(version, "v2");
    let mut snapshot = super::DiscoverySnapshot::default();
    super::ingest_resource_list(
        name,
        version,
        doc.as_ref().unwrap(),
        &DiscoveryFilter::empty(),
        &mut Default::default(),
        &mut snapshot,
    );
    assert_eq!(snapshot.resources.len(), 1);
    let widget = &snapshot.resources[0];
    assert!(widget.namespaced && widget.has_status);
    assert_eq!(widget.kind, "Widget");
    assert!(plan.versions[1].2.is_none());
}
