//! Shared typed test resources (`TestPod`, `TestNode`) and encoding helpers for
//! `rk-informer` integration and property tests over `rk_client_api::mock::MockClient`.

use std::collections::BTreeMap;

use rk_api_meta::{ManagedFieldsEntry, ObjectMeta, OwnerReference};
use rk_client_api::mock::MockClient;
use rk_client_api::{
    ClientError, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource, ObjectRef,
    RawObject, ResourceObject,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TestPod {
    pub(crate) meta: ObjectMeta,
    pub(crate) node_name: Option<String>,
    pub(crate) phase: String,
}

impl TestPod {
    pub(crate) fn new(ns: &str, name: &str, rv: &str) -> Self {
        Self {
            meta: ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                resource_version: rv.to_owned(),
                uid: format!("uid-{ns}-{name}"),
                ..ObjectMeta::default()
            },
            node_name: None,
            phase: "Pending".to_owned(),
        }
    }

    pub(crate) fn with_uid(mut self, uid: &str) -> Self {
        uid.clone_into(&mut self.meta.uid);
        self
    }

    pub(crate) fn with_node(mut self, node: Option<&str>) -> Self {
        self.node_name = node.map(str::to_owned);
        self
    }

    pub(crate) fn with_phase(mut self, phase: &str) -> Self {
        phase.clone_into(&mut self.phase);
        self
    }

    pub(crate) fn with_label(mut self, k: &str, v: &str) -> Self {
        self.meta
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(k.to_owned(), v.to_owned());
        self
    }

    pub(crate) fn with_owner(mut self, uid: &str) -> Self {
        self.meta.owner_references.push(OwnerReference {
            uid: uid.to_owned(),
            ..OwnerReference::default()
        });
        self
    }

    pub(crate) fn with_managed_field(mut self, manager: &str) -> Self {
        self.meta.managed_fields.push(ManagedFieldsEntry {
            manager: manager.to_owned(),
            ..ManagedFieldsEntry::default()
        });
        self
    }

    pub(crate) fn to_raw(&self) -> RawObject {
        let body = self
            .encode(ContentFormat::Protobuf)
            .expect("encode TestPod");
        RawObject::from_body(body).with_resource_version(self.meta.resource_version.clone())
    }

    pub(crate) fn obj_ref(&self) -> ObjectRef {
        ObjectRef::namespaced(Self::gvr(), &self.meta.namespace, &self.meta.name)
    }

    pub(crate) fn seed_into(&self, mock: &MockClient) {
        mock.seed_object(&self.obj_ref(), self.to_raw())
            .expect("seed TestPod");
    }
}

impl ResourceObject for TestPod {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Pod")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.meta
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.meta
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        // Simple deterministic pipe-delimited codec (no serde_json dependency needed):
        // ns|name|uid|rv|node|phase|k1=v1,k2=v2|o1,o2|m1,m2
        let labels = self
            .meta
            .labels
            .as_ref()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let owners = self
            .meta
            .owner_references
            .iter()
            .map(|o| o.uid.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let managers = self
            .meta
            .managed_fields
            .iter()
            .map(|m| m.manager.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let node = self.node_name.as_deref().unwrap_or("");
        let wire = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.meta.namespace,
            self.meta.name,
            self.meta.uid,
            self.meta.resource_version,
            node,
            self.phase,
            labels,
            owners,
            managers,
        );
        Ok(EncodedBody::new(format, wire))
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        let text =
            core::str::from_utf8(body.as_slice()).map_err(|e| ClientError::codec(e.to_string()))?;
        let parts: Vec<&str> = text.splitn(9, '|').collect();
        if parts.len() != 9 {
            return Err(ClientError::codec(format!(
                "malformed TestPod wire: {text}"
            )));
        }
        let labels = if parts[6].is_empty() {
            None
        } else {
            let mut map = BTreeMap::new();
            for pair in parts[6].split(',') {
                if let Some((k, v)) = pair.split_once('=') {
                    map.insert(k.to_owned(), v.to_owned());
                }
            }
            Some(map)
        };
        let owner_references = if parts[7].is_empty() {
            Vec::new()
        } else {
            parts[7]
                .split(',')
                .map(|uid| OwnerReference {
                    uid: uid.to_owned(),
                    ..OwnerReference::default()
                })
                .collect()
        };
        let managed_fields = if parts[8].is_empty() {
            Vec::new()
        } else {
            parts[8]
                .split(',')
                .map(|manager| ManagedFieldsEntry {
                    manager: manager.to_owned(),
                    ..ManagedFieldsEntry::default()
                })
                .collect()
        };
        Ok(Self {
            meta: ObjectMeta {
                namespace: parts[0].to_owned(),
                name: parts[1].to_owned(),
                uid: parts[2].to_owned(),
                resource_version: parts[3].to_owned(),
                labels,
                owner_references,
                managed_fields,
                ..ObjectMeta::default()
            },
            node_name: (!parts[4].is_empty()).then(|| parts[4].to_owned()),
            phase: parts[5].to_owned(),
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TestNode {
    pub(crate) meta: ObjectMeta,
    pub(crate) ready: bool,
}

impl TestNode {
    pub(crate) fn new(name: &str, rv: &str, ready: bool) -> Self {
        Self {
            meta: ObjectMeta {
                name: name.to_owned(),
                resource_version: rv.to_owned(),
                uid: format!("node-uid-{name}"),
                ..ObjectMeta::default()
            },
            ready,
        }
    }

    pub(crate) fn to_raw(&self) -> RawObject {
        let body = self
            .encode(ContentFormat::Protobuf)
            .expect("encode TestNode");
        RawObject::from_body(body).with_resource_version(self.meta.resource_version.clone())
    }

    pub(crate) fn seed_into(&self, mock: &MockClient) {
        let target = ObjectRef::cluster(Self::gvr(), &self.meta.name);
        mock.seed_object(&target, self.to_raw())
            .expect("seed TestNode");
    }
}

impl ResourceObject for TestNode {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("nodes")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Node")
    }

    fn is_namespaced() -> bool {
        false
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.meta
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.meta
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let wire = format!(
            "{}|{}|{}|{}",
            self.meta.name, self.meta.uid, self.meta.resource_version, self.ready
        );
        Ok(EncodedBody::new(format, wire))
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        let text =
            core::str::from_utf8(body.as_slice()).map_err(|e| ClientError::codec(e.to_string()))?;
        let parts: Vec<&str> = text.splitn(4, '|').collect();
        if parts.len() != 4 {
            return Err(ClientError::codec(format!(
                "malformed TestNode wire: {text}"
            )));
        }
        Ok(Self {
            meta: ObjectMeta {
                name: parts[0].to_owned(),
                uid: parts[1].to_owned(),
                resource_version: parts[2].to_owned(),
                ..ObjectMeta::default()
            },
            ready: parts[3] == "true",
        })
    }
}
