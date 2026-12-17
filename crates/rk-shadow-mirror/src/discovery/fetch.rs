//! Shared root negotiation and bounded version reads. Never pass a raw
//! RemoteClient around the source guard or target gate.

use std::collections::BTreeSet;

use rk_client_api::{ClientErrorKind, ContentFormat};
use rk_client_remote::ConditionalResponse;
use serde_json::Value;
use tokio::task::JoinSet;

use super::{
    MirrorError, ReadOnlySource, TargetClient, aggregated, extract_string_array,
    ordered_group_versions,
};

const MAX_IN_FLIGHT: usize = 12;

#[derive(Clone)]
pub(crate) enum Client {
    Source(ReadOnlySource),
    Target(TargetClient),
}

#[derive(Default)]
pub(super) struct Plan {
    // A missing document means legacy discovery or a stale aggregated version.
    pub(super) versions: Vec<(String, String, Option<Value>)>,
    serves_apiextensions: bool,
}

pub(crate) struct Batch {
    pub(crate) docs: Vec<(String, String, Result<Value, MirrorError>)>,
    pub(super) serves_apiextensions: bool,
}

impl Plan {
    pub(super) fn note_group(&mut self, name: &str) {
        self.serves_apiextensions |= name == rk_crd::GROUP;
    }

    fn legacy(root: &Value, core: bool) -> Self {
        let mut plan = Self::default();
        if core {
            for version in extract_string_array(root, "versions") {
                plan.versions.push((String::new(), version, None));
            }
        } else if let Some(groups) = root.get("groups").and_then(Value::as_array) {
            for group in groups {
                let Some(name) = group
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                plan.note_group(name);
                for version in ordered_group_versions(group) {
                    plan.versions.push((name.to_owned(), version, None));
                }
            }
        }
        plan
    }
}

impl Client {
    async fn legacy(&self, path: &str) -> Result<Value, MirrorError> {
        match self {
            Self::Source(client) => client.get_discovery_json(path).await,
            Self::Target(client) => client.get_discovery_json(path).await,
        }
    }

    async fn root(&self, path: &str) -> Result<Plan, MirrorError> {
        let core = path == "/api";
        let response = match self {
            Self::Source(client) => client.aggregated_root(path).await,
            Self::Target(client) => client.aggregated_root(path).await,
        };
        let plan = match response {
            Ok(ConditionalResponse::Modified {
                format: ContentFormat::Json,
                body,
                ..
            }) => {
                // The negotiated Accept also allows a legacy root. Use it
                // directly, avoiding an extra request on older clusters.
                // Malformed JSON falls back to legacy discovery like protobuf.
                match serde_json::from_slice::<Value>(&body) {
                    Ok(root) if root.get(if core { "versions" } else { "groups" }).is_some() => {
                        Some(Plan::legacy(&root, core))
                    }
                    Ok(root) => aggregated::json_root(&root, core),
                    Err(_err) => None,
                }
            }
            Ok(ConditionalResponse::Modified {
                format: ContentFormat::Protobuf,
                body,
                ..
            }) => aggregated::protobuf_root(&body, core),
            Err(error)
                if !error.client_error().is_some_and(|e| {
                    matches!(e.status_code(), Some(404 | 406 | 415 | 501))
                        || e.kind() == ClientErrorKind::Codec
                }) =>
            {
                return Err(error);
            }
            _ => None,
        };
        match plan {
            Some(plan) => Ok(plan),
            None => Ok(Plan::legacy(&self.legacy(path).await?, core)),
        }
    }

    /// Catalog resolution only needs the named groups in its filter.
    pub(crate) async fn load(
        &self,
        groups: Option<&BTreeSet<String>>,
    ) -> Result<Batch, MirrorError> {
        let mut plan = if groups.is_some() {
            Box::pin(self.root("/apis")).await?
        } else {
            let (mut core, named) =
                tokio::try_join!(Box::pin(self.root("/api")), Box::pin(self.root("/apis")))?;
            core.serves_apiextensions = named.serves_apiextensions;
            core.versions.extend(named.versions);
            core
        };
        if let Some(groups) = groups {
            plan.versions.retain(|(group, _, _)| groups.contains(group));
        }

        let mut docs = Vec::with_capacity(plan.versions.len());
        let mut jobs = JoinSet::new();
        for (index, (group, version, doc)) in plan.versions.into_iter().enumerate() {
            if let Some(doc) = doc {
                docs.push((index, (group, version, Ok(doc))));
                continue;
            }
            if jobs.len() == MAX_IN_FLIGHT {
                docs.push(next(&mut jobs).await?);
            }
            let client = self.clone();
            jobs.spawn(async move {
                let path = if group.is_empty() {
                    format!("/api/{version}")
                } else {
                    format!("/apis/{group}/{version}")
                };
                let doc = client.legacy(&path).await;
                (index, (group, version, doc))
            });
        }
        while !jobs.is_empty() {
            docs.push(next(&mut jobs).await?);
        }
        // Preferred version must win even if its request finishes last.
        docs.sort_unstable_by_key(|(index, _)| *index);
        Ok(Batch {
            docs: docs.into_iter().map(|(_, doc)| doc).collect(),
            serves_apiextensions: plan.serves_apiextensions,
        })
    }
}

async fn next<T: 'static>(jobs: &mut JoinSet<T>) -> Result<T, MirrorError> {
    jobs.join_next()
        .await
        .ok_or_else(|| MirrorError::discovery("missing discovery task"))?
        .map_err(|e| MirrorError::discovery(format!("discovery task failed: {e}")))
}
