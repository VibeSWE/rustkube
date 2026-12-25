//! `status.extendedResourceClaimStatus` against a v1.38 API server, which
//! keeps the stored value when a `pods/status` write omits the field or sets
//! it to `null` (`podStatusStrategy.PrepareForUpdate`).

use super::*;

async fn get_pod(client: &Api, ctx: &RequestContext, name: &str) -> Pod {
    let ns = NamespaceScope::namespaced("ns");
    let options = GetOptions::default();
    let pod = client.get_typed::<PodObject>(ctx, ns, name, &options).await;
    pod.unwrap().0
}

fn claim_name(pod: &Pod) -> Option<&str> {
    let status = pod.status.extended_resource_claim_status.as_deref();
    status.map(|s| s.resource_claim_name.as_str())
}

/// Points the status of `pod` at `claim`, as a scheduler does before it binds.
async fn point_at(client: &Api, ctx: &RequestContext, pod: &Pod, claim: &str) -> Pod {
    let body = format!(
        r#"{{"metadata":{{"uid":"{}"}},"status":{{"extendedResourceClaimStatus":{{"resourceClaimName":"{claim}","requestMappings":[{{"containerName":"app","resourceName":"example.com/gpu","requestName":"r"}}]}}}}}}"#,
        pod.metadata.uid
    );
    let target = ObjectRef::namespaced(PodObject::gvr(), "ns", &pod.metadata.name);
    let raw = client
        .patch_subresource(
            ctx,
            &target,
            &Subresource::Status,
            PatchBody::strategic_merge_patch(body.into_bytes()),
            &PatchOptions::default(),
        )
        .await
        .unwrap();
    PodObject::decode(&raw.body).unwrap().0
}

fn core_with(node: &Node, class: &DeviceClass, slice: &ResourceSlice) -> Core {
    let mut core = SchedulerCore::new(&opts_preempt_dra(), FakeClock::new());
    core.on_node_event(&added(NodeObject(node.clone())));
    core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
        class.clone(),
    ))));
    core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
        slice.clone(),
    ))));
    core
}

/// The claim is gone before the cleanup runs: no request on the claim fences
/// the predecessor's bind, so the write on the Pod status has to, although it
/// cannot clear the status.
#[tokio::test]
async fn cleanup_of_a_gone_claim_fences_a_late_bind() {
    let (client, ctx, node, class, slice) = setup_ext_cluster(Vec::new()).await;
    let pod = create_ext_pod(&client, &ctx, "p").await;
    let mut claim = create_allocated_ext_claim(&client, &ctx, "stale", &pod, &[]).await;
    let pending = point_at(&client, &ctx, &pod, "stale").await;
    let late_bind = rk_scheduler::report::binding_for(&pending, "n1");

    let mut restarted = core_with(&node, &class, &slice);
    restarted.on_dra_event(&DraEvent::ResourceClaim(added(ResourceClaimObject(
        claim.clone(),
    ))));
    restarted.on_pod_event(&added(PodObject(pending.clone())));
    assert!(matches!(
        restarted.schedule_one(),
        Some(CycleOutcome::Unschedulable(_))
    ));
    let job = restarted.take_dra_recoveries().into_iter().next().unwrap();

    claim.metadata.finalizers.clear();
    client
        .update_typed(&ctx, &ResourceClaimObject(claim), &UpdateOptions::default())
        .await
        .unwrap();
    client
        .delete_typed::<ResourceClaimObject>(
            &ctx,
            NamespaceScope::namespaced("ns"),
            "stale",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let out = recover_claim(&client, &ctx, job, DraOptions::default()).await;
    assert!(matches!(out, DraRecoveryOutcome::Settled(None)), "{out:?}");
    let options = CreateOptions::default();
    let late = client.bind_pod(&ctx, "ns", "p", &late_bind, &options).await;
    assert!(late.is_err(), "a bind of the version before the cleanup");
    let after = get_pod(&client, &ctx, "p").await;
    assert!(after.spec.node_name.is_empty());
    assert_ne!(
        after.metadata.resource_version,
        pending.metadata.resource_version
    );
    assert_eq!(claim_name(&after), Some("stale"));
}

/// The name of a deleted claim that stays in the status does not keep the Pod
/// from being scheduled, and gives way to the claim of the next attempt.
#[tokio::test]
async fn the_next_attempt_replaces_a_stale_claim_name() {
    let (client, ctx, node, class, slice) = setup_ext_cluster(Vec::new()).await;
    let pod = create_ext_pod(&client, &ctx, "p").await;
    let pending = point_at(&client, &ctx, &pod, "stale").await;

    let mut core = core_with(&node, &class, &slice);
    core.on_pod_event(&added(PodObject(pending)));
    let Some(CycleOutcome::Bind(req)) = core.schedule_one() else {
        panic!("the Pod must schedule");
    };
    let plan = req.dra.as_deref().unwrap();
    bind_pod_dra(&client, &ctx, plan, DraOptions::default())
        .await
        .unwrap();
    let after = get_pod(&client, &ctx, "p").await;
    let new = claim_name(&after).unwrap();
    assert_ne!(new, "stale");
    assert_eq!(
        devices_of(&get_claim(&client, &ctx, new).await),
        ["g0"],
        "{new}"
    );
}
