//! `node.k8s.io/v1` strategy warnings: port of `GetWarningsForRuntimeClass`
//! (`k8s.io/kubernetes/pkg/api/node/util.go`, Kubernetes v1.37.3).

use rk_api_core::warnings::deprecated_node_label_message;

use crate::node_v1::RuntimeClass;

/// `GetWarningsForRuntimeClass` (create and update): deprecated node labels
/// among the `scheduling.nodeSelector` keys (sorted; upstream iterates a Go
/// map).
#[must_use]
pub fn warnings_for_runtime_class(rc: &RuntimeClass) -> Vec<String> {
    rc.scheduling
        .as_deref()
        .and_then(|s| s.node_selector.as_ref())
        .into_iter()
        .flat_map(|m| m.keys())
        .filter_map(|key| deprecated_node_label_message(key))
        .map(|msg| format!("scheduling.nodeSelector: {msg}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_v1::Scheduling;

    #[test]
    fn deprecated_node_selector_label_warns() {
        let mut rc = RuntimeClass::default();
        assert!(warnings_for_runtime_class(&rc).is_empty());
        rc.scheduling = Some(Box::new(Scheduling {
            node_selector: Some(
                [
                    ("beta.kubernetes.io/arch".to_owned(), "amd64".to_owned()),
                    ("kubernetes.io/os".to_owned(), "linux".to_owned()),
                ]
                .into_iter()
                .collect(),
            ),
            tolerations: Vec::new(),
        }));
        assert_eq!(
            warnings_for_runtime_class(&rc),
            ["scheduling.nodeSelector: deprecated since v1.14; use \"kubernetes.io/arch\" instead"]
        );
    }
}
