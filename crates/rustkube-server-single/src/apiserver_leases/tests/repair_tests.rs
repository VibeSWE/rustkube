use super::*;

#[tokio::test]
async fn foreign_slice_conflict_keeps_needs_repair_and_heals_on_unforced_reconcile() {
    let (store, client, _clock) = cluster().await;
    let ctx = RequestContext::new(bootstrap_identity());
    let ns = NamespaceScope::Namespaced("default".to_owned());

    // Replace any pre-bootstrapped `kubernetes` EndpointSlice with a foreign-managed one.
    drop(
        client
            .delete_typed::<EndpointSliceObj>(
                &ctx,
                ns.clone(),
                "kubernetes",
                &rk_client_api::DeleteOptions::default(),
            )
            .await,
    );
    let mut foreign = rk_api_discovery::EndpointSlice::default();
    foreign.metadata.name = "kubernetes".to_owned();
    foreign.metadata.namespace = "default".to_owned();
    foreign.metadata.labels = Some(BTreeMap::from([(
        "endpointslice.kubernetes.io/managed-by".to_owned(),
        "external-manager".to_owned(),
    )]));
    foreign.address_type = "IPv4".to_owned();
    client
        .create_typed(&ctx, &Kube::new(foreign), &CreateOptions::default())
        .await
        .unwrap();

    let mut v = voter(&store, &client, 11);
    let t0 = Instant::now();
    v.renew().await.unwrap();
    v.reconcile_once(t0, false).await.unwrap();
    assert!(
        v.needs_repair,
        "foreign-managed slice conflict must keep needs_repair=true"
    );

    // Remove the foreign slice; an unforced reconcile on the next 10 s tick
    // must NOT wait for the 60 s full reconcile interval and must adopt it.
    client
        .delete_typed::<EndpointSliceObj>(
            &ctx,
            ns.clone(),
            "kubernetes",
            &rk_client_api::DeleteOptions::default(),
        )
        .await
        .unwrap();

    v.renew().await.unwrap();
    v.reconcile_once(t0 + MASTER_LEASE_RENEW_INTERVAL, false)
        .await
        .unwrap();
    assert!(
        !v.needs_repair,
        "clearing the foreign conflict must clear needs_repair"
    );
    let slice = client
        .get_typed::<EndpointSliceObj>(
            &ctx,
            ns,
            "kubernetes",
            &rk_client_api::GetOptions::default(),
        )
        .await
        .expect("our voter must immediately publish the replacement slice");
    assert_eq!(
        slice
            .0
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("endpointslice.kubernetes.io/managed-by"))
            .map(String::as_str),
        Some("rustkube-apiserver")
    );
}
