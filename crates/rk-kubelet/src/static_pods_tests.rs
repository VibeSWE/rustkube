//! Unit tests for static pod YAML/JSON parsing, normalization, hashing, and
//! [`crate::mirror_pod::MirrorUidMap`].

use std::collections::BTreeMap;
use std::path::Path;

use rk_api_core::core_v1 as v1;
use rk_api_meta::OwnerReference;

use crate::mirror_pod::{
    CONFIG_HASH_ANNOTATION_KEY, CONFIG_MIRROR_ANNOTATION_KEY, CONFIG_SOURCE_ANNOTATION_KEY,
    FILE_SOURCE, MirrorUidMap, build_mirror_pod, config_hash, has_node_controller_owner_ref,
    mirror_hash,
};
use crate::static_pods::{generate_static_pod_name, parse_static_manifest};

#[test]
fn parses_grace_period_yaml_with_block_scalar_and_normalizes() {
    // Exact shape produced by upstream `mirror_pod_grace_period_test.go:345-363`.
    let yaml = "\
apiVersion: v1
kind: Pod
metadata:
  creationTimestamp: null
  name: graceful-pod-1
  namespace: e2e-ns
spec:
  containers:
  - args:
    - -c
    - |
      _term() {
      echo \"Caught SIGTERM signal!\"
      sleep 100
      }
      trap _term SIGTERM
      sleep 1000
    command:
    - /bin/sh
    image: registry.k8s.io/e2e-test-images/busybox:1.36.1-1
    name: m-test
    resources: {}
  terminationGracePeriodSeconds: 20
status: {}
";
    let path = Path::new("/etc/kubernetes/manifests/e2e-ns-graceful-pod-1.yaml");
    let pods = parse_static_manifest(yaml, path, "Worker-Node-1").expect("parse");
    assert_eq!(pods.len(), 1);
    let item = pods.first().expect("one pod");
    assert_eq!(item.pod.metadata.name, "graceful-pod-1-worker-node-1");
    assert_eq!(item.pod.metadata.namespace, "e2e-ns");
    assert_eq!(item.pod.metadata.generation, 0);
    assert_eq!(item.pod.spec.node_name, "Worker-Node-1");
    assert_eq!(item.pod.spec.termination_grace_period_seconds, Some(20));
    assert_eq!(config_hash(&item.pod), Some(item.config_hash.as_str()));
    assert_eq!(
        item.pod
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CONFIG_SOURCE_ANNOTATION_KEY))
            .map(String::as_str),
        Some(FILE_SOURCE)
    );
    let containers = item.pod.spec.containers.as_deref().expect("containers");
    let c0 = containers.first().expect("c0");
    assert_eq!(c0.name, "m-test");
    assert_eq!(c0.command, vec!["/bin/sh"]);
    assert_eq!(c0.args.len(), 2);
    assert!(
        c0.args
            .get(1)
            .is_some_and(|s| s.contains("trap _term SIGTERM\nsleep 1000\n")),
        "block scalar script must preserve newlines: {:?}",
        c0.args
    );
}

#[test]
fn parses_envfiles_yaml_manifest_with_file_key_ref_and_empty_dir() {
    let yaml = "\
apiVersion: v1
kind: Pod
metadata:
  name: static-envfiles
  namespace: test-ns
spec:
  initContainers:
  - name: setup-envfile
    image: busybox:1.36
    command:
    - sh
    - -c
    - echo CONFIG_1=\\'value1\\' > /data/config.env && echo CONFIG_2=\\'value2\\' >> /data/config.env
    volumeMounts:
    - name: config
      mountPath: /data
  containers:
  - name: use-envfile
    image: busybox:1.36
    command: [\"sh\", \"-c\", \"env | sort\"]
    env:
    - name: CONFIG_1
      valueFrom:
        fileKeyRef:
          volumeName: config
          path: config.env
          key: CONFIG_1
  restartPolicy: Never
  volumes:
  - name: config
    emptyDir: {}
";
    let path = Path::new("/tmp/manifests/envfiles.yaml");
    let pods = parse_static_manifest(yaml, path, "n1").expect("parse envfiles");
    assert_eq!(pods.len(), 1);
    let p = &pods.first().expect("pod").pod;
    assert_eq!(
        p.metadata.name,
        generate_static_pod_name("static-envfiles", "n1")
    );
    assert_eq!(p.spec.restart_policy, "Never");
    assert_eq!(p.spec.init_containers.len(), 1);
    let c0 = p
        .spec
        .containers
        .as_deref()
        .and_then(|c| c.first())
        .expect("app container");
    let fkr = c0
        .env
        .first()
        .and_then(|e| e.value_from.as_deref())
        .and_then(|vf| vf.file_key_ref.as_deref())
        .expect("fileKeyRef");
    assert_eq!(fkr.volume_name, "config");
    assert_eq!(fkr.path, "config.env");
    assert_eq!(fkr.key, "CONFIG_1");
}

#[test]
fn hash_is_deterministic_and_sensitive_to_spec_changes() {
    let base = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"},"spec":{"containers":[{"name":"test","image":"nginx:1"}]}}"#;
    let img_changed = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"},"spec":{"containers":[{"name":"test","image":"pause:1"}]}}"#;
    let deadline_changed = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"},"spec":{"activeDeadlineSeconds":3000,"containers":[{"name":"test","image":"nginx:1"}]}}"#;
    let init_changed = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"},"spec":{"initContainers":[{"name":"init","image":"pause:1"}],"containers":[{"name":"test","image":"nginx:1"}]}}"#;
    let path = Path::new("/manifests/p1.yaml");

    let h1a = parse_static_manifest(base, path, "n1").expect("base")[0]
        .config_hash
        .clone();
    let h1b = parse_static_manifest(base, path, "n1").expect("base2")[0]
        .config_hash
        .clone();
    let h2 = parse_static_manifest(img_changed, path, "n1").expect("img")[0]
        .config_hash
        .clone();
    let h3 = parse_static_manifest(deadline_changed, path, "n1").expect("deadline")[0]
        .config_hash
        .clone();
    let h4 = parse_static_manifest(init_changed, path, "n1").expect("init")[0]
        .config_hash
        .clone();

    assert_eq!(h1a, h1b);
    assert_ne!(h1a, h2);
    assert_ne!(h1a, h3);
    assert_ne!(h1a, h4);
    assert_ne!(h2, h3);
}

#[test]
fn rejects_disallowed_api_references_and_truncated_yaml() {
    let path = Path::new("/manifests/bad.yaml");
    let with_sa = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"serviceAccountName":"default","containers":[{"name":"c","image":"img"}]}}"#;
    assert!(parse_static_manifest(with_sa, path, "n1").is_err());

    let with_secret = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"volumes":[{"name":"s","secret":{"secretName":"tok"}}],"containers":[{"name":"c","image":"img"}]}}"#;
    assert!(parse_static_manifest(with_secret, path, "n1").is_err());

    // Empty / truncated file (mid `O_TRUNC|O_CREATE` write).
    assert!(parse_static_manifest("", path, "n1").is_err());
    assert!(parse_static_manifest("apiVersion: v1\nkind: Pod\nmetadata:\n", path, "n1").is_err());
}

#[test]
fn build_mirror_pod_sets_required_annotations_and_single_node_owner_ref() {
    let raw = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"ns1"},"spec":{"containers":[{"name":"test","image":"nginx:1"}]}}"#;
    let parsed = parse_static_manifest(raw, Path::new("/m/p1.yaml"), "node-a").expect("parse");
    let static_pod = &parsed.first().expect("pod").pod;
    let mirror = build_mirror_pod(static_pod, "node-a", "node-uid-42");

    assert!(mirror.metadata.uid.is_empty());
    assert_eq!(mirror.metadata.generation, 0);
    assert_eq!(mirror.spec.node_name, "node-a");
    assert_eq!(config_hash(&mirror), mirror_hash(&mirror));
    assert!(config_hash(&mirror).is_some());
    assert_eq!(
        mirror
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CONFIG_SOURCE_ANNOTATION_KEY))
            .map(String::as_str),
        Some(FILE_SOURCE)
    );
    assert!(has_node_controller_owner_ref(
        &mirror,
        "node-a",
        "node-uid-42"
    ));
    assert_eq!(mirror.metadata.owner_references.len(), 1);
}

#[test]
fn mirror_uid_map_security_and_rebinding() {
    let map = MirrorUidMap::new();
    map.set_node_uid("node-uid-1");
    map.register_static_name("default", "static-a-node-1");
    map.register_static_uid("static-uid-1");

    // Unbound static pod resolves to `(None, true)`.
    assert_eq!(map.resolve_status_target("static-uid-1"), (None, true));
    // Regular API pod resolves to `(Some(uid), false)`.
    assert_eq!(
        map.resolve_status_target("api-uid-9"),
        (Some(std::borrow::Cow::Borrowed("api-uid-9")), false)
    );

    // Bind -> rebind cleans up old reverse mapping.
    map.bind("static-uid-1", "mirror-uid-1");
    assert_eq!(
        map.resolve_status_target("static-uid-1"),
        (Some(std::borrow::Cow::Borrowed("mirror-uid-1")), true)
    );
    assert_eq!(map.runtime_uid_for_api("mirror-uid-1"), "static-uid-1");

    map.bind("static-uid-1", "mirror-uid-2");
    assert_eq!(map.static_uid_for_mirror("mirror-uid-1"), None);
    assert_eq!(map.runtime_uid_for_api("mirror-uid-2"), "static-uid-1");

    // Forged API pod with fake annotations (no local static pod, no node ownerRef)
    // is NOT treated as a managed mirror pod even when static pods are enabled.
    let mut forged = v1::Pod::default();
    forged.metadata.namespace = "default".to_owned();
    forged.metadata.name = "forged".to_owned();
    forged.metadata.uid = "forged-uid".to_owned();
    forged.metadata.annotations = Some(BTreeMap::from([
        (CONFIG_MIRROR_ANNOTATION_KEY.to_owned(), "fake".to_owned()),
        (CONFIG_HASH_ANNOTATION_KEY.to_owned(), "fake".to_owned()),
        (
            CONFIG_SOURCE_ANNOTATION_KEY.to_owned(),
            FILE_SOURCE.to_owned(),
        ),
    ]));
    assert!(!map.is_managed_mirror_pod(&forged, true, "node-1"));

    // An orphaned mirror pod with valid node controller ownerRef IS recognized
    // when static pods are enabled so the controller cleans it up without running it.
    forged.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Node".to_owned(),
        name: "node-1".to_owned(),
        uid: "node-uid-1".to_owned(),
        controller: Some(true),
        block_owner_deletion: None,
    }];
    assert!(map.is_managed_mirror_pod(&forged, true, "node-1"));
    assert!(!map.is_managed_mirror_pod(&forged, false, "node-1"));
}
