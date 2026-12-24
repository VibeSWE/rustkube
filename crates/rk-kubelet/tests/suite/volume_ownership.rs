//! File ownership of the volumes whose files the kubelet writes:
//! `defaultUser` / `user` (KEP-5936, `AtomicWriteVolumeUserFields`, on by
//! default since v1.38).

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::core_v1 as v1;
use rk_client_api::{Identity, RequestContext};
use rk_kubelet::SystemClock;
use rk_kubelet::downward::PodRuntimeFacts;
use rk_kubelet::fake::FakeApiServer;
use rk_kubelet::volumes::{VolumeKind, fetch_volume_sources, plan_volumes};

use crate::harness::{NS, container, pod};

fn vol(name: &str, volume_source: v1::VolumeSource) -> v1::Volume {
    v1::Volume {
        name: name.to_owned(),
        volume_source,
    }
}

fn items(user: Option<i64>) -> Vec<v1::KeyToPath> {
    vec![v1::KeyToPath {
        key: "k".to_owned(),
        path: "f".to_owned(),
        user,
        ..v1::KeyToPath::default()
    }]
}

fn pod_name(user: Option<i64>) -> Vec<v1::DownwardAPIVolumeFile> {
    vec![v1::DownwardAPIVolumeFile {
        path: "name".to_owned(),
        field_ref: Some(Box::new(v1::ObjectFieldSelector {
            field_path: "metadata.name".to_owned(),
            ..v1::ObjectFieldSelector::default()
        })),
        user,
        ..v1::DownwardAPIVolumeFile::default()
    }]
}

fn object(name: &str) -> v1::LocalObjectReference {
    v1::LocalObjectReference {
        name: name.to_owned(),
    }
}

/// One volume of each kind; `default_user` on the volume, `user` on its item.
fn volumes(default_user: Option<i64>, user: Option<i64>) -> Vec<v1::Volume> {
    let token = v1::VolumeProjection {
        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
            path: "token".to_owned(),
            expiration_seconds: Some(3600),
            user,
            ..v1::ServiceAccountTokenProjection::default()
        })),
        ..v1::VolumeProjection::default()
    };
    let secret = v1::VolumeProjection {
        secret: Some(Box::new(v1::SecretProjection {
            local_object_reference: object("s"),
            items: items(user),
            ..v1::SecretProjection::default()
        })),
        ..v1::VolumeProjection::default()
    };
    let downward = v1::VolumeProjection {
        downward_api: Some(Box::new(v1::DownwardAPIProjection {
            items: pod_name(user),
        })),
        ..v1::VolumeProjection::default()
    };
    vec![
        vol(
            "configmap",
            v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: object("c"),
                    items: items(user),
                    default_user,
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "secret",
            v1::VolumeSource {
                secret: Some(Box::new(v1::SecretVolumeSource {
                    secret_name: "s".to_owned(),
                    items: items(user),
                    default_user,
                    ..v1::SecretVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "downward",
            v1::VolumeSource {
                downward_api: Some(Box::new(v1::DownwardAPIVolumeSource {
                    items: pod_name(user),
                    default_user,
                    ..v1::DownwardAPIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "projected",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![token, secret, downward]),
                    default_user,
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ]
}

/// Upstream e2e "should set ownership when `DefaultUser` or User is present"
/// (service account tokens) and its `configMap`, secret, `downwardAPI` and
/// projected siblings: `user` beats `defaultUser`, which beats the pod's own
/// `runAsUser`; a token whose owner is known is `0600`.
#[tokio::test]
async fn default_user_and_user_own_the_volume_files() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let mut config_map = v1::ConfigMap::default();
    config_map.metadata.name = "c".to_owned();
    config_map.metadata.namespace = NS.to_owned();
    config_map.data = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
    api.create(&config_map).expect("configMap");
    let mut secret = v1::Secret::default();
    secret.metadata.name = "s".to_owned();
    secret.metadata.namespace = NS.to_owned();
    secret.data = Some(BTreeMap::from([("k".to_owned(), Some(b"v".to_vec()))]));
    api.create(&secret).expect("secret");
    let ctx = RequestContext::new(Identity::node("node-1").expect("id"));

    // (runAsUser, defaultUser, user) -> owner.
    for (run_as_user, default_user, user, want) in [
        (None, None, None, None),
        (None, Some(1001), None, Some(1001)),
        (None, None, Some(1001), Some(1001)),
        (None, Some(1000), Some(1001), Some(1001)),
        (None, Some(1000), Some(0), Some(0)),
        (Some(1000), Some(1001), None, Some(1001)),
        (Some(1000), None, Some(1001), Some(1001)),
        (Some(1000), None, None, Some(1000)),
    ] {
        let case =
            format!("runAsUser {run_as_user:?}, defaultUser {default_user:?}, user {user:?}");
        let mut p = pod("own", vec![container("app")]);
        "uid-own".clone_into(&mut p.metadata.uid);
        p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_user,
            ..v1::PodSecurityContext::default()
        }));
        p.spec.volumes = volumes(default_user, user);
        let sources = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
            .await
            .expect("sources");
        let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default()).expect("plans");
        assert_eq!(plans.len(), 4, "{case}");
        for plan in plans {
            let VolumeKind::Payload { payload, .. } = &plan.kind else {
                panic!("{case}: {:?} is not a payload", plan.name);
            };
            assert!(!payload.is_empty(), "{case}: {:?} is empty", plan.name);
            for (path, file) in payload {
                assert_eq!(file.fs_user, want, "{case}: {}/{path}", plan.name);
                let mode = if path == "token" && want.is_some() {
                    0o600
                } else {
                    0o644
                };
                assert_eq!(file.mode, mode, "{case}: {}/{path}", plan.name);
            }
        }
    }
}
