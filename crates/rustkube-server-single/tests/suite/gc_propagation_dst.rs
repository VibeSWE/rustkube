//! Seeded sweep of garbage-collector deletion semantics on the shipped
//! server (real apiserver finalizer handling + real garbage collector)
//! against a model of upstream `pkg/controller/garbagecollector`
//! (`test/integration/garbagecollector`: `TestCascadingDeletion`,
//! `TestCreateWithNonExistentOwner`, `TestOrphaning`,
//! `TestSolidOwnerDoesNotBlockWaitingOwner`,
//! `TestNonBlockingOwnerRefDoesNotBlock`, `TestBlockingOwnerRefDoesBlock`,
//! `TestMixedRelationships`).
//!
//! Each seed builds a random ownership DAG of `ConfigMap`s (several owners
//! per object, random `blockOwnerDeletion`, sometimes an owner that never
//! existed), waits for the collector to settle it, deletes one object with
//! a random propagation policy and waits for the settled end state. The
//! model of the end state (timing-independent, as the collector is
//! eventually consistent):
//!
//! * an object with an owner reference to an absent owner is deleted when
//!   none of its owners exists, otherwise the references to absent owners
//!   are removed (`attemptToDeleteItem`: solid vs dangling / waiting
//!   owners), repeated to a fixpoint (cascades);
//! * `Background` / `Foreground` deletion removes the object and then
//!   cascades as above (`Foreground` only orders it);
//! * `Orphan` deletion first strips the references to the object from its
//!   dependents, which all survive.
//!
//! `W5A_GC_SEED` (first seed, default 0) and `W5A_GC_ITERS` (seeds,
//! default 6) replay or widen the sweep.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_client_api::{
    CreateOptions, DeleteOptions, GroupVersionResource, Identity, ListOptions, NamespaceScope,
    ObjectRef, RequestContext, RkClient,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

use super::CmObj;

const NS: &str = "default";
const SETTLE: Duration = Duration::from_secs(60);
const HOLD: Duration = Duration::from_millis(1500);
const POLICIES: &[&str] = &["Background", "Foreground", "Orphan"];

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Node(usize),
    /// An owner that never existed.
    Ghost,
}

#[derive(Clone, Debug)]
struct World {
    alive: BTreeSet<usize>,
    /// Owner references of every object (deduplicated, with `blockOwnerDeletion`).
    refs: BTreeMap<usize, BTreeMap<Owner, bool>>,
}

impl World {
    fn exists(&self, o: Owner) -> bool {
        matches!(o, Owner::Node(j) if self.alive.contains(&j))
    }

    /// The collector's fixpoint.
    fn settle(&mut self) {
        loop {
            let mut changed = false;
            for i in self.alive.clone() {
                let owners: Vec<Owner> = self.refs[&i].keys().copied().collect();
                if owners.iter().all(|o| self.exists(*o)) {
                    continue;
                }
                changed = true;
                if owners.iter().any(|o| self.exists(*o)) {
                    let keep: BTreeSet<Owner> =
                        owners.into_iter().filter(|o| self.exists(*o)).collect();
                    self.refs
                        .get_mut(&i)
                        .unwrap()
                        .retain(|o, _| keep.contains(o));
                } else {
                    self.alive.remove(&i);
                }
            }
            if !changed {
                return;
            }
        }
    }

    fn delete(&mut self, victim: usize, policy: &str) {
        if policy == "Orphan" {
            for r in self.refs.values_mut() {
                r.remove(&Owner::Node(victim));
            }
        }
        self.alive.remove(&victim);
        self.settle();
    }
}

fn gen_world(rng: &mut Rng) -> World {
    let n = 3 + rng.below(5);
    let mut refs = BTreeMap::new();
    for i in 0..n {
        let mut r = BTreeMap::new();
        if i > 0 {
            for _ in 0..rng.below(3) {
                r.insert(Owner::Node(rng.below(i)), rng.chance(50));
            }
        }
        if rng.chance(12) {
            r.insert(Owner::Ghost, rng.chance(50));
        }
        refs.insert(i, r);
    }
    World {
        alive: (0..n).collect(),
        refs,
    }
}

fn cm_ref(name: &str) -> ObjectRef {
    ObjectRef::namespaced(GroupVersionResource::new("", "v1", "configmaps"), NS, name)
}

/// `name -> owner uids` of this seed's objects as served.
async fn observe(
    remote: &RemoteClient,
    ctx: &RequestContext,
    prefix: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    let list = remote
        .list_typed::<CmObj>(
            ctx,
            NamespaceScope::Namespaced(NS.to_owned()),
            &ListOptions::default(),
        )
        .await
        .unwrap();
    list.items
        .into_iter()
        .filter(|o| o.0.metadata.name.starts_with(prefix))
        .map(|o| {
            let owners =
                o.0.metadata
                    .owner_references
                    .iter()
                    .map(|r| r.uid.clone())
                    .collect();
            (o.0.metadata.name, owners)
        })
        .collect()
}

fn expected(
    w: &World,
    names: &[String],
    uids: &[String],
    ghost_uid: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    w.alive
        .iter()
        .map(|&i| {
            let owners = w.refs[&i]
                .keys()
                .map(|o| match o {
                    Owner::Node(j) => uids[*j].clone(),
                    Owner::Ghost => ghost_uid.to_owned(),
                })
                .collect();
            (names[i].clone(), owners)
        })
        .collect()
}

/// Waits until the served state equals `want`, then checks it holds.
async fn settle_to(
    remote: &RemoteClient,
    ctx: &RequestContext,
    prefix: &str,
    want: &BTreeMap<String, BTreeSet<String>>,
    what: &str,
    log: &str,
) {
    let deadline = Instant::now() + SETTLE;
    loop {
        let got = observe(remote, ctx, prefix).await;
        if got == *want {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: never settled to the model\nwant {want:?}\ngot  {got:?}\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let until = Instant::now() + HOLD;
    while Instant::now() < until {
        let got = observe(remote, ctx, prefix).await;
        assert_eq!(got, *want, "{what}: drifted after settling\n{log}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn run_seed(remote: &RemoteClient, ctx: &RequestContext, seed: u64) {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5741);
    let mut w = gen_world(&mut rng);
    let prefix = format!("gc{seed}-");
    let names: Vec<String> = (0..w.refs.len()).map(|i| format!("{prefix}n{i}")).collect();
    let ghost_name = format!("{prefix}ghost");
    let ghost_uid = format!("00000000-0000-4000-8000-{seed:012x}");
    let mut log = format!("seed {seed}: refs {:?}\n", w.refs);

    let mut uids: Vec<String> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let owner_references = w.refs[&i]
            .iter()
            .map(|(o, block)| {
                let (oname, uid) = match o {
                    Owner::Node(j) => (names[*j].clone(), uids[*j].clone()),
                    Owner::Ghost => (ghost_name.clone(), ghost_uid.clone()),
                };
                OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: oname,
                    uid,
                    controller: None,
                    block_owner_deletion: Some(*block),
                }
            })
            .collect();
        let cm = CmObj(ConfigMap {
            metadata: ObjectMeta {
                name: name.clone(),
                namespace: NS.to_owned(),
                owner_references,
                ..ObjectMeta::default()
            },
            ..ConfigMap::default()
        });
        let created = remote
            .create_typed(ctx, &cm, &CreateOptions::default())
            .await
            .unwrap_or_else(|e| panic!("create {name}: {e}\n{log}"));
        uids.push(created.0.metadata.uid.clone());
    }

    // Objects whose owners never existed go first.
    w.settle();
    writeln!(log, "after creation: alive {:?} refs {:?}", w.alive, w.refs).unwrap();
    let want = expected(&w, &names, &uids, &ghost_uid);
    settle_to(remote, ctx, &prefix, &want, "creation", &log).await;

    let candidates: Vec<usize> = w.alive.iter().copied().collect();
    if candidates.is_empty() {
        return;
    }
    let victim = candidates[rng.below(candidates.len())];
    let policy = POLICIES[rng.below(POLICIES.len())];
    writeln!(log, "delete n{victim} propagationPolicy={policy}").unwrap();
    remote
        .delete(
            ctx,
            &cm_ref(&names[victim]),
            &DeleteOptions {
                propagation_policy: Some(policy.to_owned()),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("delete: {e}\n{log}"));
    w.delete(victim, policy);
    writeln!(log, "model end: alive {:?} refs {:?}", w.alive, w.refs).unwrap();
    let want = expected(&w, &names, &uids, &ghost_uid);
    settle_to(remote, ctx, &prefix, &want, "deletion", &log).await;
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_propagation_matches_the_upstream_model() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let first = env_u64("W5A_GC_SEED", 0);
    for seed in first..first + env_u64("W5A_GC_ITERS", 6) {
        Box::pin(run_seed(&remote, &ctx, seed)).await;
    }
    h.shutdown().await.unwrap();
}
