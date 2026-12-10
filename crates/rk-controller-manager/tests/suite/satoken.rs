//! End-to-end tests for the ServiceAccount token controller
//! ([`rk_controller_manager::satoken`]) inside [`ControllerManager`]
//! against [`FakeServer`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{Secret, ServiceAccount};
use rk_api_meta::ObjectMeta;
use rk_authn::{
    BoundObjectKind, BoundObjectRecord, FixedClock, InMemoryBoundObjectStore,
    SECRET_TYPE_SERVICE_ACCOUNT_TOKEN, ServiceAccountTokenAuthenticator, SigningKey,
    SigningKeyRing,
};
use rk_controller_manager::satoken::{
    DATA_CA_CRT, DATA_NAMESPACE, DATA_TOKEN, SA_NAME_ANNOTATION, SA_UID_ANNOTATION,
};
use rk_controller_manager::{ControllerManagerConfig, ControllerName};

use crate::fake::FakeServer;
use crate::{PEM, base_config, consistently, eventually, make_ns, start, stop};

const NS: &str = "tok";

fn issuer() -> Arc<ServiceAccountTokenAuthenticator> {
    Arc::new(
        ServiceAccountTokenAuthenticator::new(
            "https://kubernetes.default.svc",
            Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap())),
        )
        .unwrap(),
    )
}

fn config(issuer: &Arc<ServiceAccountTokenAuthenticator>) -> ControllerManagerConfig {
    ControllerManagerConfig {
        sa_token_issuer: Some(Arc::clone(issuer)),
        ..base_config(&[ControllerName::ServiceAccountToken])
    }
}

fn meta(name: &str) -> ObjectMeta {
    ObjectMeta {
        name: name.to_owned(),
        namespace: NS.to_owned(),
        ..ObjectMeta::default()
    }
}

fn token_secret(name: &str, ann: &[(&str, &str)]) -> Secret {
    let mut s = Secret {
        metadata: meta(name),
        type_: SECRET_TYPE_SERVICE_ACCOUNT_TOKEN.to_owned(),
        ..Secret::default()
    };
    s.metadata.annotations = Some(
        ann.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    );
    s
}

fn data(s: &Secret, key: &str) -> Vec<u8> {
    s.data
        .as_ref()
        .and_then(|d| d.get(key).cloned().flatten())
        .unwrap_or_default()
}

fn secret(server: &FakeServer, name: &str) -> Option<Secret> {
    server.get::<Secret>(NS, name)
}

/// Upstream `TestTokenCreation` "new serviceaccount token secret": token,
/// `ca.crt` and `namespace` are filled in, the UID is recorded, and the
/// token authenticates as the ServiceAccount against the live objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_secret_is_populated_with_a_verifiable_legacy_token() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    let sa = server
        .create_obj(ServiceAccount {
            metadata: meta("builder"),
            ..ServiceAccount::default()
        })
        .await;
    server
        .create_obj(token_secret(
            "builder-token",
            &[(SA_NAME_ANNOTATION, "builder")],
        ))
        .await;
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    eventually(&server, NS, "token filled", || {
        secret(&server, "builder-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    let s = secret(&server, "builder-token").unwrap();
    assert_eq!(data(&s, DATA_CA_CRT), PEM.as_bytes());
    assert_eq!(data(&s, DATA_NAMESPACE), NS.as_bytes());
    assert_eq!(
        s.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(SA_UID_ANNOTATION)),
        Some(&sa.metadata.uid)
    );
    let token = String::from_utf8(data(&s, DATA_TOKEN)).unwrap();
    let live = InMemoryBoundObjectStore::new();
    live.insert(
        BoundObjectKind::ServiceAccount,
        NS,
        "builder",
        &sa.metadata.uid,
    );
    let mut rec = BoundObjectRecord::new(s.metadata.uid.clone());
    rec.secret_type = Some(s.type_.clone());
    rec.secret_token = Some(token.clone().into_bytes());
    live.insert_record(BoundObjectKind::Secret, NS, "builder-token", rec);
    let v = iss
        .verify_token(&token, &[], &live, &FixedClock::new(1))
        .unwrap();
    assert_eq!(v.identity.username, "system:serviceaccount:tok:builder");
    stop(h).await;
}

/// Upstream `deleteToken`: a token Secret whose ServiceAccount is gone (or
/// was recreated with another UID) is deleted; deleting a ServiceAccount
/// deletes its token Secrets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_secrets_follow_their_service_account() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    server
        .create_obj(ServiceAccount {
            metadata: meta("builder"),
            ..ServiceAccount::default()
        })
        .await;
    server
        .create_obj(token_secret(
            "builder-token",
            &[(SA_NAME_ANNOTATION, "builder")],
        ))
        .await;
    server
        .create_obj(token_secret(
            "ghost-token",
            &[(SA_NAME_ANNOTATION, "ghost")],
        ))
        .await;
    server
        .create_obj(token_secret(
            "stale-token",
            &[
                (SA_NAME_ANNOTATION, "builder"),
                (SA_UID_ANNOTATION, "old-uid"),
            ],
        ))
        .await;
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    eventually(&server, NS, "orphaned token secrets deleted", || {
        secret(&server, "ghost-token").is_none() && secret(&server, "stale-token").is_none()
    })
    .await;
    eventually(&server, NS, "live token filled", || {
        secret(&server, "builder-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    server
        .delete_obj::<ServiceAccount>(NS, "builder", None)
        .await
        .unwrap();
    eventually(&server, NS, "token secret of deleted SA removed", || {
        secret(&server, "builder-token").is_none()
    })
    .await;
    stop(h).await;
}

/// A token already present is never replaced; Secrets of other types or
/// without the ServiceAccount annotation are never touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_tokens_and_unmanaged_secrets_are_left_alone() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    server
        .create_obj(ServiceAccount {
            metadata: meta("builder"),
            ..ServiceAccount::default()
        })
        .await;
    let mut kept = token_secret("kept-token", &[(SA_NAME_ANNOTATION, "builder")]);
    kept.data = Some(BTreeMap::from([
        (DATA_TOKEN.to_owned(), Some(b"pre-existing".to_vec())),
        (DATA_NAMESPACE.to_owned(), Some(NS.as_bytes().to_vec())),
        (DATA_CA_CRT.to_owned(), Some(PEM.as_bytes().to_vec())),
    ]));
    let kept = server.create_obj(kept).await;
    let mut opaque = token_secret("opaque", &[(SA_NAME_ANNOTATION, "ghost")]);
    opaque.type_ = "Opaque".to_owned();
    let opaque = server.create_obj(opaque).await;
    let bare = server.create_obj(token_secret("bare", &[])).await;
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    consistently("no writes", Duration::from_millis(500), || {
        [&kept, &opaque, &bare].iter().all(|s| {
            secret(&server, &s.metadata.name)
                .is_some_and(|now| now.metadata.resource_version == s.metadata.resource_version)
        })
    })
    .await;
    stop(h).await;
}

/// Upstream `LegacyServiceAccountTokenNoAutoGeneration` (GA since v1.27,
/// locked on): the controller never creates a token Secret for a
/// ServiceAccount, whether the account predates the controller or is created
/// while it runs. It only fills Secrets a user created. The final fill proves
/// the controller was live for the whole quiet window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_accounts_never_get_an_auto_generated_token_secret() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    server
        .create_obj(ServiceAccount {
            metadata: meta("before"),
            ..ServiceAccount::default()
        })
        .await;
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    server
        .create_obj(ServiceAccount {
            metadata: meta("after"),
            ..ServiceAccount::default()
        })
        .await;
    consistently("no secret generated", Duration::from_millis(1500), || {
        server.list::<Secret>(Some(NS)).is_empty()
    })
    .await;
    server
        .create_obj(token_secret(
            "after-token",
            &[(SA_NAME_ANNOTATION, "after")],
        ))
        .await;
    eventually(&server, NS, "user-created token secret filled", || {
        secret(&server, "after-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    assert_eq!(server.list::<Secret>(Some(NS)).len(), 1);
    stop(h).await;
}

/// Without a signer the controller does not run, even when named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_needs_the_signer() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    server
        .create_obj(token_secret(
            "ghost-token",
            &[(SA_NAME_ANNOTATION, "ghost")],
        ))
        .await;
    let h = start(&server, base_config(&[ControllerName::ServiceAccountToken])).await;
    consistently(
        "no signer: nothing deleted",
        Duration::from_millis(400),
        || secret(&server, "ghost-token").is_some(),
    )
    .await;
    stop(h).await;
}

/// F-201 (upstream `generateTokenIfNeeded`'s ResourceVersion check): a token
/// Secret re-annotated to another ServiceAccount between the controller's
/// cached read and its live GET is not filled for the cached
/// ServiceAccount; the update requeues it and the token is signed for the
/// ServiceAccount the Secret names now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_is_signed_for_the_service_account_the_live_secret_names() {
    use std::sync::atomic::Ordering;

    let server = FakeServer::new();
    make_ns(&server, NS).await;
    for name in ["first", "second"] {
        server
            .create_obj(ServiceAccount {
                metadata: meta(name),
                ..ServiceAccount::default()
            })
            .await;
    }
    let second = server.get::<ServiceAccount>(NS, "second").unwrap();
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    let hung_before = server.hung_gets.load(Ordering::SeqCst);
    let release = server.pause_get("", "secrets", "rebind-token");
    server
        .create_obj(token_secret(
            "rebind-token",
            &[(SA_NAME_ANNOTATION, "first")],
        ))
        .await;
    eventually(
        &server,
        NS,
        "controller parked in the live secret GET",
        || server.hung_gets.load(Ordering::SeqCst) > hung_before,
    )
    .await;
    // A concurrent writer rebinds the Secret while the controller still
    // holds its cached copy naming `first`.
    let mut rebound = secret(&server, "rebind-token").unwrap();
    rebound.metadata.annotations = Some(BTreeMap::from([
        (SA_NAME_ANNOTATION.to_owned(), "second".to_owned()),
        (SA_UID_ANNOTATION.to_owned(), second.metadata.uid.clone()),
    ]));
    server.update_now(rebound);
    release.notify_one();
    eventually(&server, NS, "token filled", || {
        secret(&server, "rebind-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    let s = secret(&server, "rebind-token").unwrap();
    let ann = s.metadata.annotations.clone().unwrap_or_default();
    assert_eq!(
        ann.get(SA_NAME_ANNOTATION).map(String::as_str),
        Some("second")
    );
    assert_eq!(ann.get(SA_UID_ANNOTATION), Some(&second.metadata.uid));
    let token = String::from_utf8(data(&s, DATA_TOKEN)).unwrap();
    let live = InMemoryBoundObjectStore::new();
    live.insert(
        BoundObjectKind::ServiceAccount,
        NS,
        "second",
        &second.metadata.uid,
    );
    let mut rec = BoundObjectRecord::new(s.metadata.uid.clone());
    rec.secret_type = Some(s.type_.clone());
    rec.secret_token = Some(token.clone().into_bytes());
    live.insert_record(BoundObjectKind::Secret, NS, "rebind-token", rec);
    let v = iss
        .verify_token(&token, &[], &live, &FixedClock::new(1))
        .unwrap();
    assert_eq!(v.identity.username, "system:serviceaccount:tok:second");
    stop(h).await;
}

fn secret_refs(server: &FakeServer, sa: &str) -> Vec<String> {
    server
        .get::<ServiceAccount>(NS, sa)
        .map(|sa| sa.secrets.into_iter().map(|r| r.name).collect())
        .unwrap_or_default()
}

fn with_refs(server: &FakeServer, sa: &str, refs: &[&str]) {
    let mut live = server.get::<ServiceAccount>(NS, sa).unwrap();
    live.secrets = refs
        .iter()
        .map(|n| rk_api_core::ObjectReference {
            name: (*n).to_owned(),
            ..rk_api_core::ObjectReference::default()
        })
        .collect();
    server.update_now(live);
}

/// RC6-SA-REF, upstream `syncSecret` → `removeSecretReference`
/// (`tokens_controller.go:305`, `:452-489`): deleting a token Secret removes
/// its reference from the live ServiceAccount it names, keeping every other
/// reference; a ServiceAccount whose UID is not the one the Secret recorded
/// is never edited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_token_secret_removes_its_service_account_reference() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    for name in ["holder", "keeper"] {
        server
            .create_obj(ServiceAccount {
                metadata: meta(name),
                ..ServiceAccount::default()
            })
            .await;
    }
    server
        .create_obj(token_secret("ref-token", &[(SA_NAME_ANNOTATION, "holder")]))
        .await;
    with_refs(&server, "holder", &["ref-token", "other-secret"]);
    let iss = issuer();
    let h = start(&server, config(&iss)).await;
    eventually(&server, NS, "token filled", || {
        secret(&server, "ref-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    server
        .delete_obj::<Secret>(NS, "ref-token", None)
        .await
        .unwrap();
    eventually(&server, NS, "reference removed", || {
        secret_refs(&server, "holder") == ["other-secret"]
    })
    .await;

    // UID guard: a token Secret recorded for another `keeper` (old UID) is
    // deleted by the controller itself; the current `keeper` keeps its list.
    with_refs(&server, "keeper", &["stale-token"]);
    server
        .create_obj(token_secret(
            "stale-token",
            &[
                (SA_NAME_ANNOTATION, "keeper"),
                (SA_UID_ANNOTATION, "old-uid"),
            ],
        ))
        .await;
    eventually(&server, NS, "stale token deleted", || {
        secret(&server, "stale-token").is_none()
    })
    .await;
    consistently("keeper untouched", Duration::from_millis(500), || {
        secret_refs(&server, "keeper") == ["stale-token"]
    })
    .await;
    stop(h).await;
}

/// RC7-12 (F-253), upstream `syncSecret` queue key carries the deleted
/// Secret's UID and `saName`/`saUID`: two lifetimes of one Secret name,
/// each naming a different ServiceAccount, deleted while the first one's
/// cleanup is still retrying, BOTH get their reference removed; neither
/// tombstone replaces the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rapid_reuse_of_a_token_secret_name_removes_every_deleted_reference() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    for name in ["sa-first", "sa-second"] {
        server
            .create_obj(ServiceAccount {
                metadata: meta(name),
                ..ServiceAccount::default()
            })
            .await;
        with_refs(&server, name, &["reused-token", "kept"]);
    }
    let iss = issuer();
    let h = start(&server, config(&iss)).await;

    // First lifetime, for `sa-first`: filled, then deleted while reads of
    // `sa-first` fail, so its reference removal keeps retrying.
    server
        .create_obj(token_secret(
            "reused-token",
            &[(SA_NAME_ANNOTATION, "sa-first")],
        ))
        .await;
    eventually(&server, NS, "first token filled", || {
        secret(&server, "reused-token").is_some_and(|s| !data(&s, DATA_TOKEN).is_empty())
    })
    .await;
    let failed = server.fail_gets_of("", "serviceaccounts", "sa-first");
    server
        .delete_obj::<Secret>(NS, "reused-token", None)
        .await
        .unwrap();
    eventually(&server, NS, "first cleanup is retrying", || {
        failed.load(std::sync::atomic::Ordering::SeqCst) >= 1
    })
    .await;

    // Second lifetime under the same name, for `sa-second`, deleted before
    // the first cleanup could succeed.
    server
        .create_obj(token_secret(
            "reused-token",
            &[(SA_NAME_ANNOTATION, "sa-second")],
        ))
        .await;
    server
        .delete_obj::<Secret>(NS, "reused-token", None)
        .await
        .unwrap();
    server.clear_get_faults();

    // Precondition: the newer deletion is cleaned up.
    eventually(&server, NS, "second reference removed", || {
        secret_refs(&server, "sa-second") == ["kept"]
    })
    .await;
    // The older deletion must not have been lost to the newer one.
    eventually(
        &server,
        NS,
        "first reference removed (not coalesced)",
        || secret_refs(&server, "sa-first") == ["kept"],
    )
    .await;
    stop(h).await;
}
