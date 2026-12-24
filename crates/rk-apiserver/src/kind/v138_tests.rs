//! Per-kind rules that changed in Kubernetes v1.38.0.

use super::*;

fn bodies(errs: &ErrorList) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect()
}

fn meta(annotations: &[(&str, &str)]) -> ObjectMeta {
    ObjectMeta {
        name: "web".to_owned(),
        namespace: "default".to_owned(),
        resource_version: "7".to_owned(),
        annotations: Some(
            annotations
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        ),
        ..ObjectMeta::default()
    }
}

/// `ValidateDeploymentStatusUpdate` / `ValidateReplicaSetStatusUpdate` /
/// `ValidateJobUpdateStatus`: the delegation annotations are immutable
/// through `/status` too, where annotations stay writable.
#[test]
fn delegation_annotations_are_immutable_through_status() {
    const WORKLOAD: &str = "scheduling.k8s.io/workload-name";
    let want = ["metadata.annotations[scheduling.k8s.io/workload-name]: \
         Invalid value: \"x\": field is immutable"];
    let (old, new) = (meta(&[(WORKLOAD, "w")]), meta(&[(WORKLOAD, "x")]));

    let deployment = |metadata: &ObjectMeta| Deployment {
        metadata: metadata.clone(),
        ..Deployment::default()
    };
    assert_eq!(
        bodies(&deployment(&new).validate_status_update(&deployment(&old))),
        want
    );
    assert!(
        deployment(&old)
            .validate_status_update(&deployment(&old))
            .is_empty()
    );

    let replica_set = |metadata: &ObjectMeta| ReplicaSet {
        metadata: metadata.clone(),
        ..ReplicaSet::default()
    };
    assert_eq!(
        bodies(&replica_set(&new).validate_status_update(&replica_set(&old))),
        want
    );

    let job = |metadata: &ObjectMeta| Job {
        metadata: metadata.clone(),
        ..Job::default()
    };
    assert_eq!(bodies(&job(&new).validate_status_update(&job(&old))), want);
}
