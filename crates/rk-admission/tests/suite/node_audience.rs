//! `NodeRestriction` token audiences (v1.38): the
//! `request-serviceaccounts-token-audience` grant is consulted both when the
//! Pod does not reference the audience and when a volume source of the Pod
//! does not resolve. Cases of upstream
//! `plugin/pkg/admission/noderestriction/admission_test.go`.

use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionObject, AdmissionOperation, FakeClusterState,
};
use rk_api_authentication::{BoundObjectReference, TokenRequest, TokenRequestSpec};
use rk_api_core::core_v1::{
    CSIPersistentVolumeSource, CSIVolumeSource, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeClaimVolumeSource, Pod, Volume, VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{GroupVersionResource, Identity, Subresource};

const DRIVER: &str = "com.example.csi.mydriver";

fn meta(namespace: &str, name: &str) -> ObjectMeta {
    ObjectMeta {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        uid: format!("{name}-uid"),
        ..ObjectMeta::default()
    }
}

/// A Pod on `mynode` with one volume per source.
fn state_with_pod(sources: Vec<VolumeSource>) -> FakeClusterState {
    let mut pod = Pod {
        metadata: meta("default", "mypod"),
        ..Pod::default()
    };
    "mynode".clone_into(&mut pod.spec.node_name);
    pod.spec.volumes = sources
        .into_iter()
        .enumerate()
        .map(|(i, volume_source)| Volume {
            name: format!("v{i}"),
            volume_source,
        })
        .collect();
    let mut state = FakeClusterState::with_defaults();
    state.add_pod(pod);
    state
}

fn inline_csi() -> VolumeSource {
    VolumeSource {
        csi: Some(Box::new(CSIVolumeSource {
            driver: DRIVER.to_owned(),
            ..CSIVolumeSource::default()
        })),
        ..VolumeSource::default()
    }
}

fn claim(name: &str) -> VolumeSource {
    VolumeSource {
        persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
            claim_name: name.to_owned(),
            ..PersistentVolumeClaimVolumeSource::default()
        })),
        ..VolumeSource::default()
    }
}

fn add_claim(state: &mut FakeClusterState) {
    let mut pvc = PersistentVolumeClaim {
        metadata: meta("default", "pvclaim"),
        ..PersistentVolumeClaim::default()
    };
    "pvname".clone_into(&mut pvc.spec.volume_name);
    state.add_pvc(pvc);
}

fn add_volume(state: &mut FakeClusterState) {
    let mut pv = PersistentVolume {
        metadata: meta("", "pvname"),
        ..PersistentVolume::default()
    };
    pv.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
        driver: DRIVER.to_owned(),
        ..CSIPersistentVolumeSource::default()
    }));
    state.add_pv(pv);
}

/// Requests a token for `mysa` with audience `foo` as `mynode`; the error's
/// message on refusal.
fn request(state: &FakeClusterState) -> Result<(), String> {
    let attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        Identity::node("mynode").expect("valid node identity"),
    )
    .with_namespace("default")
    .with_name("mysa")
    .with_subresource(Subresource::Token);
    let mut obj = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            audiences: Some(vec!["foo".to_owned()]),
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "mypod".to_owned(),
                uid: "mypod-uid".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    AdmissionChain::new()
        .admit(&attrs, &mut obj, None, state)
        .map(drop)
        .map_err(|e| {
            assert_eq!(e.status_code(), 403);
            e.to_string()
        })
}

/// Refused with `error` until the node is granted the audience.
fn denied_until_granted(mut state: FakeClusterState, error: &str) {
    let got = request(&state).expect_err("must be forbidden without a grant");
    assert!(got.contains(error), "{got}\nwant: {error}");
    // Grants for another ServiceAccount or audience do not help.
    state.authorize_node_token_audience("mynode", "default", "other", "foo");
    state.authorize_node_token_audience("mynode", "default", "mysa", "bar");
    assert!(request(&state).is_err());
    state.authorize_node_token_audience("mynode", "default", "mysa", "foo");
    assert_eq!(request(&state), Ok(()));
}

#[test]
fn csidriver_not_found_falls_back_to_the_authorizer() {
    denied_until_granted(
        state_with_pod(vec![inline_csi()]),
        r#"error validating audience "foo": csidriver.storage.k8s.io "com.example.csi.mydriver" not found"#,
    );
}

#[test]
fn pvc_not_found_falls_back_to_the_authorizer() {
    denied_until_granted(
        state_with_pod(vec![claim("pvclaim")]),
        r#"error validating audience "foo": persistentvolumeclaim "pvclaim" not found"#,
    );
}

#[test]
fn pv_not_found_falls_back_to_the_authorizer() {
    let mut state = state_with_pod(vec![claim("pvclaim")]);
    add_claim(&mut state);
    denied_until_granted(
        state,
        r#"error validating audience "foo": persistentvolume "pvname" not found"#,
    );
}

#[test]
fn unreferenced_audience_falls_back_to_the_authorizer() {
    let mut state = state_with_pod(vec![claim("pvclaim")]);
    add_claim(&mut state);
    add_volume(&mut state);
    state.add_csi_driver_token_audience(DRIVER, "bar");
    denied_until_granted(
        state,
        r#"system:node:mynode is not authorized to request tokens for audience "foo""#,
    );
}

/// One unresolved volume does not hide another that references the audience,
/// and several distinct failures are aggregated like `NewAggregate`.
#[test]
fn lookup_errors_are_aggregated_and_never_hide_a_reference() {
    let sources = vec![claim("gone"), claim("gone"), inline_csi()];
    let mut state = state_with_pod(sources);
    let got = request(&state).expect_err("nothing resolves");
    assert!(
        got.contains(
            r#"[persistentvolumeclaim "gone" not found, csidriver.storage.k8s.io "com.example.csi.mydriver" not found]"#
        ),
        "{got}"
    );
    state.add_csi_driver_token_audience(DRIVER, "foo");
    assert_eq!(request(&state), Ok(()));
}
