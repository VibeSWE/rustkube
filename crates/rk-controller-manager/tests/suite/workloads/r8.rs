//! Served-surface R2 (finding 8): the Job controller creates its Pods from
//! the prepared template as upstream `manageJob` does — the template's own
//! labels survive (a `manualSelector` Job keeps a previous Job's
//! `batch.kubernetes.io/controller-uid`), the tracking finalizer is never
//! duplicated, and an indexed Pod's `generateName` keeps its `-<index>-`
//! suffix when the Job name is truncated.

use rk_api_batch::Job;
use rk_api_core::Pod;
use rk_controller_manager::ControllerName;
use rk_controller_manager::workloads::job::{
    CONTROLLER_UID_LABEL, JOB_COMPLETION_INDEX, JOB_NAME_LABEL, JOB_TRACKING_FINALIZER,
};

use super::super::fake::FakeServer;
use super::super::{base_config, consistently, eventually, labels, make_ns, start, stop};
use super::{SHORT, job, pods_of};

/// A replacement Job with `manualSelector: true` whose selector and
/// template keep the previous Job's `controller-uid` (accepted by the API):
/// its Pods must carry exactly the template's labels, so they still match
/// the Job's own selector. Overwriting the label with the new Job's UID
/// made every created Pod a selector mismatch: released at once and
/// replaced forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_manual_selector_keeps_the_template_controller_uid() {
    const OLD_UID: &str = "0c5e5b0e-old-job-uid";
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8a").await;
    let mut j = job("r8a", "manual", Some(2), 2);
    j.spec.manual_selector = Some(true);
    let wanted = labels(&[
        ("app", "manual"),
        (CONTROLLER_UID_LABEL, OLD_UID),
        ("controller-uid", OLD_UID),
        (JOB_NAME_LABEL, "previous"),
        ("job-name", "previous"),
    ]);
    j.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels(&[(CONTROLLER_UID_LABEL, OLD_UID)])),
        ..rk_api_meta::LabelSelector::default()
    }));
    j.spec.template.metadata.labels = Some(wanted.clone());
    let j = server.create_now(j);
    assert_ne!(j.metadata.uid, OLD_UID);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r8a", "two pods created", || {
        pods_of(&server, "r8a", "manual").len() == 2
    })
    .await;
    let check = || {
        let pods = server.list::<Pod>(Some("r8a"));
        pods.len() == 2
            && pods.iter().all(|p| {
                p.metadata.labels.as_ref() == Some(&wanted)
                    && p.metadata.deletion_timestamp.is_none()
                    && p.metadata
                        .owner_references
                        .iter()
                        .any(|o| o.uid == j.metadata.uid && o.controller == Some(true))
            })
    };
    assert!(check(), "{:?}", server.list::<Pod>(Some("r8a")));
    // Selector mismatches would be released and replaced over and over.
    consistently("exactly the two matching pods stay", SHORT, check).await;
    let live: Job = server.get::<Job>("r8a", "manual").unwrap_or_default();
    assert_eq!(live.status.active, 2, "{:?}", live.status);
    stop(h).await;
}

/// A template that already lists the tracking finalizer yields a Pod with
/// exactly one (upstream `appendJobCompletionFinalizerIfNotFound`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_tracking_finalizer_is_not_duplicated() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8b").await;
    let mut j = job("r8b", "fin", Some(1), 1);
    j.spec.template.metadata.finalizers = vec![
        "example.com/keep".to_owned(),
        JOB_TRACKING_FINALIZER.to_owned(),
    ];
    server.create_now(j);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r8b", "pod created", || {
        pods_of(&server, "r8b", "fin").len() == 1
    })
    .await;
    let pod = pods_of(&server, "r8b", "fin").remove(0);
    assert_eq!(
        pod.metadata.finalizers,
        ["example.com/keep", JOB_TRACKING_FINALIZER]
    );
    stop(h).await;
}

/// Upstream `podGenerateNameWithIndex`: a 63-character Job name is cut so
/// that `<prefix>-<index>-` fits the 58 characters a generated name may
/// take, the index suffix intact (plain truncation by the API server would
/// cut the index off, and both indexes would then share one prefix).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_job_indexed_generate_name_keeps_the_index_suffix() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "r8c").await;
    let name = "j".repeat(63);
    let mut j = job("r8c", &name, Some(12), 12);
    j.spec.completion_mode = Some("Indexed".to_owned());
    server.create_now(j);
    let h = start(&server, base_config(&[ControllerName::Job])).await;
    eventually(&server, "r8c", "twelve pods created", || {
        pods_of(&server, "r8c", &name).len() == 12
    })
    .await;
    let mut seen = Vec::new();
    for p in pods_of(&server, "r8c", &name) {
        let index: u32 = p
            .metadata
            .label(JOB_COMPLETION_INDEX)
            .and_then(|i| i.parse().ok())
            .expect("completion index label");
        let suffix = format!("-{index}-");
        let want = format!("{}{suffix}", &name[..58 - suffix.len()]);
        assert_eq!(p.metadata.generate_name, want, "index {index}");
        assert_eq!(p.metadata.generate_name.len(), 58);
        // The hostname is the untruncated `<job>-<index>` (upstream).
        assert_eq!(p.spec.hostname, format!("{name}-{index}"));
        seen.push(index);
    }
    seen.sort_unstable();
    assert_eq!(seen, (0..12).collect::<Vec<u32>>());
    stop(h).await;
}
