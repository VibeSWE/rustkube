//! What image GC keeps, and the collection of images by age.

use super::*;

/// Collects image references / IDs used by active pods so node-level image GC
/// never removes an image still needed by a running or starting pod.
pub(super) fn active_image_refs<E: KubeletEnv>(
    sh: &Shared<E>,
    active: &[crate::eviction::SourcedPod<Arc<PodObj>>],
) -> HashSet<String> {
    let mut in_use = HashSet::new();
    let collect_pod = |p: &rk_api_core::core_v1::Pod, set: &mut HashSet<String>| {
        for c in p
            .spec
            .containers
            .iter()
            .flatten()
            .chain(&p.spec.init_containers)
        {
            if !c.image.is_empty() {
                set.insert(c.image.clone());
            }
        }
        for ec in &p.spec.ephemeral_containers {
            if !ec.ephemeral_container_common.image.is_empty() {
                set.insert(ec.ephemeral_container_common.image.clone());
            }
        }
        // KEP-4639: an `image` volume's layers are the lower layers of a
        // live read-only overlay — never reclaimed under it.
        for v in &p.spec.volumes {
            if let Some(iv) = v.volume_source.image.as_deref() {
                if !iv.reference.is_empty() {
                    set.insert(iv.reference.clone());
                }
            }
        }
        for st in p
            .status
            .container_statuses
            .iter()
            .chain(&p.status.init_container_statuses)
            .chain(&p.status.ephemeral_container_statuses)
        {
            if !st.image.is_empty() {
                set.insert(st.image.clone());
            }
            if !st.image_id.is_empty() {
                set.insert(st.image_id.clone());
            }
        }
    };
    for p in active {
        collect_pod(&p.pod.0, &mut in_use);
    }
    // Also protect pods currently starting or terminating (Gated / Terminating).
    for tx in lock(&sh.senders).values() {
        let pod = Arc::clone(&tx.borrow().pod);
        if !crate::status::is_terminal_phase(&pod.status.phase) {
            collect_pod(&pod.0, &mut in_use);
        }
    }
    in_use
}

/// Everything image GC must keep: images of active pods and the persisted
/// image-volume records. `None` when those records cannot be read.
pub(super) async fn image_gc_roots<E: KubeletEnv>(
    sh: &Shared<E>,
    active: &[crate::eviction::SourcedPod<Arc<PodObj>>],
) -> Option<HashSet<String>> {
    let mut in_use = active_image_refs(sh, active);
    let vols = Arc::clone(&sh.deps.volumes);
    let roots = tokio::task::spawn_blocking(move || vols.image_volume_gc_roots()).await;
    let Ok(Ok(roots)) = roots else {
        return None;
    };
    in_use.extend(roots);
    Some(in_use)
}

/// `refs` plus the canonical form of every tag or digest reference in it, as
/// the image store names its images.
pub(super) fn canonical_images(refs: &HashSet<String>) -> HashSet<String> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut out = refs.clone();
    #[cfg(target_os = "linux")]
    out.extend(
        refs.iter()
            .filter_map(|r| rustkube_oci::ImageReference::parse(r).ok())
            .map(|r| r.canonical()),
    );
    out
}

/// Collects images no pod used for longer than `imageMaximumGCAge` (upstream
/// `realImageGCManager.freeOldImages`), every
/// [`crate::image_age::IMAGE_GC_PERIOD`] after the start.
pub(super) async fn image_age_gc_loop<E: KubeletEnv>(sh: Arc<Shared<E>>) {
    use crate::image_age::{IMAGE_DETECT_PERIOD, IMAGE_GC_PERIOD, ImageAges};
    use crate::runtime::ImageService as _;
    let max_age = sh.config.image_maximum_gc_age;
    let mut shutdown = sh.shutdown.clone();
    let mut ages = ImageAges::default();
    let mut next_gc = tokio::time::Instant::now() + IMAGE_GC_PERIOD;
    while !*shutdown.borrow() {
        let now = tokio::time::Instant::now();
        if let Ok(present) = sh.deps.images.list_images().await {
            let refs = canonical_images(&active_image_refs(&sh, &active_pods(&sh)));
            let used: HashSet<String> = present
                .iter()
                .filter(|i| refs.contains(&i.image) || refs.contains(&i.image_id))
                .map(|i| i.image.clone())
                .collect();
            let present: Vec<String> = present.into_iter().map(|i| i.image).collect();
            ages.observe(&present, &used, now);
        }
        if now >= next_gc {
            next_gc = now + IMAGE_GC_PERIOD;
            let old = ages.older_than(max_age, now);
            if !old.is_empty() {
                let active = active_pods(&sh);
                let _ran =
                    gated_image_gc(&sh.image_gc_gate, image_gc_roots(&sh, &active), |in_use| {
                        let images = Arc::clone(&sh.deps.images);
                        // A failed sweep is retried at the next period.
                        async move { drop(images.reclaim_images(&old, &in_use).await) }
                    })
                    .await;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(IMAGE_DETECT_PERIOD) => {}
            _ = shutdown.changed() => return,
        }
    }
}
