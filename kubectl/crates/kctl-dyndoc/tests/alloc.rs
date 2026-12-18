//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::{DynDoc, ParseLimits, ParseScratch, ScratchBuf, encode_json, parse_json_into};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while incrementing an atomic counter.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Forwards `layout` unchanged to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwards the pointer/layout obtained from `System::alloc` to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn assert_zero_allocs(f: impl FnOnce()) {
    let before = ALLOCS.load(Ordering::SeqCst);
    f();
    let after = ALLOCS.load(Ordering::SeqCst);
    assert_eq!(
        after, before,
        "unexpected heap allocations on steady-state path"
    );
}

const POD_JSON: &[u8] = br#"{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "web-7f9c8d6b5-xl2mn",
    "namespace": "production",
    "labels": {
      "app.kubernetes.io/name": "web",
      "app.kubernetes.io/component": "frontend",
      "pod-template-hash": "7f9c8d6b5"
    },
    "annotations": {
      "kubectl.kubernetes.io/restartedAt": "2026-01-01T00:00:00Z",
      "prometheus.io/scrape": "true"
    },
    "uid": "0f6b8c3e-4f1a-4d2b-9c7e-1a2b3c4d5e6f",
    "resourceVersion": "12345678",
    "creationTimestamp": "2026-01-01T00:00:00Z"
  },
  "spec": {
    "containers": [
      {
        "name": "web",
        "image": "registry.example.com/web:1.4.2",
        "imagePullPolicy": "IfNotPresent",
        "ports": [
          { "name": "http", "containerPort": 8080, "protocol": "TCP" }
        ],
        "env": [
          { "name": "RUST_LOG", "value": "info" },
          { "name": "LISTEN_ADDR", "value": "0.0.0.0:8080" }
        ],
        "resources": {
          "requests": { "cpu": "100m", "memory": "64Mi" },
          "limits": { "cpu": "500m", "memory": "256Mi" }
        },
        "readinessProbe": {
          "httpGet": { "path": "/healthz", "port": 8080, "scheme": "HTTP" },
          "initialDelaySeconds": 3,
          "periodSeconds": 10
        },
        "volumeMounts": [
          { "name": "config", "mountPath": "/etc/web", "readOnly": true }
        ]
      }
    ],
    "volumes": [
      { "name": "config", "configMap": { "name": "web-config", "optional": true } }
    ],
    "restartPolicy": "Always",
    "terminationGracePeriodSeconds": 30,
    "nodeName": "worker-03",
    "serviceAccountName": "web"
  },
  "status": {
    "phase": "Running",
    "podIP": "10.244.3.17",
    "hostIP": "10.0.0.103",
    "startTime": "2026-01-01T00:00:02Z",
    "conditions": [
      { "type": "Initialized", "status": "True", "lastTransitionTime": "2026-01-01T00:00:02Z" },
      { "type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:04Z" },
      { "type": "ContainersReady", "status": "True", "lastTransitionTime": "2026-01-01T00:00:04Z" }
    ]
  }
}"#;

#[test]
fn warmed_parse_and_encode_of_pod_is_zero_alloc() {
    let limits = ParseLimits::default();
    let mut doc = DynDoc::new_null();
    let mut scratch = ParseScratch::new();
    let mut out = ScratchBuf::with_capacity(4096);

    for _ in 0..2 {
        parse_json_into(POD_JSON, limits, &mut doc, &mut scratch).expect("warm parse");
        out.reset();
        encode_json(&doc, &mut out).expect("warm encode");
    }
    assert_eq!(
        doc.get_field(doc.root(), "kind")
            .and_then(|id| doc.as_str(id)),
        Some("Pod")
    );
    assert!(out.as_str().contains("\"kind\":\"Pod\""));

    assert_zero_allocs(|| {
        parse_json_into(POD_JSON, limits, &mut doc, &mut scratch).expect("steady parse");
        out.reset();
        encode_json(&doc, &mut out).expect("steady encode");
    });

    assert_eq!(
        doc.get_field(doc.root(), "kind")
            .and_then(|id| doc.as_str(id)),
        Some("Pod")
    );
    assert!(out.as_str().starts_with("{\"apiVersion\":\"v1\","));
}
