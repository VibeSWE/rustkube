//! The served-type registry: an immutable [`TypeRegistry`] snapshot behind
//! an atomically swapped [`CrdRegistry`].
//!
//! Readers take one `Arc` clone (a read lock held for a pointer copy) and
//! then resolve against a frozen snapshot; writers build the next snapshot
//! off to the side (copy-on-write of two small maps of `Arc`s) and publish
//! it with a single pointer swap, bumping the generation that discovery and
//! OpenAPI ETags derive from.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use crate::compile::{CompiledCrd, CompiledVersion};
use crate::conversion::{ConversionTransport, WebhookConverter};

/// One immutable view of every compiled CRD.
#[derive(Debug, Default, Clone)]
pub struct TypeRegistry {
    generation: u64,
    by_name: BTreeMap<String, Arc<CompiledCrd>>,
    /// `group` → `plural` → CRD name: nested so the request-path lookup
    /// borrows `&str` keys (zero allocation).
    by_resource: BTreeMap<String, BTreeMap<String, String>>,
}

impl TypeRegistry {
    /// Monotonic snapshot generation (`0` = empty, never written).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The CRD `name` (`<plural>.<group>`).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<CompiledCrd>> {
        self.by_name.get(name)
    }

    /// The CRD serving `group` / `plural` (established or not). Allocation
    /// free.
    #[must_use]
    pub fn by_resource(&self, group: &str, plural: &str) -> Option<&Arc<CompiledCrd>> {
        let name = self.by_resource.get(group)?.get(plural)?;
        self.by_name.get(name)
    }

    /// The established CRD and served version for `group/version` /
    /// `plural`, borrowed (zero allocation, zero refcount traffic).
    #[must_use]
    pub fn lookup(
        &self,
        group: &str,
        version: &str,
        plural: &str,
    ) -> Option<(&Arc<CompiledCrd>, &Arc<CompiledVersion>)> {
        let crd = self.by_resource(group, plural)?;
        if !crd.established {
            return None;
        }
        Some((crd, crd.served_version(version)?))
    }

    /// [`Self::lookup`] with owned handles: the request-routing lookup.
    #[must_use]
    pub fn resolve(
        &self,
        group: &str,
        version: &str,
        plural: &str,
    ) -> Option<(Arc<CompiledCrd>, Arc<CompiledVersion>)> {
        let (crd, v) = self.lookup(group, version, plural)?;
        Some((Arc::clone(crd), Arc::clone(v)))
    }

    /// Every compiled CRD, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<CompiledCrd>> {
        self.by_name.values()
    }

    /// Number of CRDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// No CRDs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// The established CRDs of `group`, by name.
    pub fn group<'a>(&'a self, group: &'a str) -> impl Iterator<Item = &'a Arc<CompiledCrd>> + 'a {
        self.by_name
            .values()
            .filter(move |c| c.established && c.group == group)
    }

    fn unindex(&mut self, crd: &CompiledCrd) {
        if let Some(m) = self.by_resource.get_mut(&crd.group) {
            if m.get(&crd.names.plural) == Some(&crd.name) {
                m.remove(&crd.names.plural);
            }
            if m.is_empty() {
                self.by_resource.remove(&crd.group);
            }
        }
    }

    fn insert(&mut self, crd: Arc<CompiledCrd>) {
        if let Some(old) = self.by_name.get(&crd.name).cloned() {
            self.unindex(&old);
        }
        self.by_resource
            .entry(crd.group.clone())
            .or_default()
            .insert(crd.names.plural.clone(), crd.name.clone());
        self.by_name.insert(crd.name.clone(), crd);
    }

    fn remove(&mut self, name: &str) -> Option<Arc<CompiledCrd>> {
        let old = self.by_name.remove(name)?;
        self.unindex(&old);
        Some(old)
    }
}

/// The atomically swapped [`TypeRegistry`] handle shared by the request
/// path, the CRD controllers and discovery.
#[derive(Debug, Default)]
pub struct CrdRegistry {
    snap: RwLock<Arc<TypeRegistry>>,
    /// The server's conversion webhook transport, attached to every
    /// `strategy: Webhook` CRD on its way into a snapshot.
    transport: RwLock<Option<Arc<dyn ConversionTransport>>>,
}

impl CrdRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The current snapshot (lock-free for practical purposes: the read
    /// lock covers one `Arc` clone).
    #[must_use]
    pub fn load(&self) -> Arc<TypeRegistry> {
        Arc::clone(&self.snap.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Copy-on-write update: the next snapshot is built from the current one
    /// **outside** the lock; the write lock only covers a pointer
    /// compare-and-swap (`f` re-runs on the newer snapshot if a concurrent
    /// update won).
    fn update(&self, mut f: impl FnMut(&mut TypeRegistry)) -> Arc<TypeRegistry> {
        loop {
            let cur = self.load();
            let mut next = TypeRegistry::clone(&cur);
            f(&mut next);
            next.generation = cur.generation.wrapping_add(1);
            let next = Arc::new(next);
            let mut guard = self.snap.write().unwrap_or_else(PoisonError::into_inner);
            if Arc::ptr_eq(&guard, &cur) {
                let old = core::mem::replace(&mut *guard, Arc::clone(&next));
                drop(guard);
                drop(old);
                return next;
            }
        }
    }

    /// Installs the conversion webhook transport and attaches it to every
    /// `strategy: Webhook` CRD already published (and every later one).
    pub fn set_conversion_transport(&self, transport: Arc<dyn ConversionTransport>) {
        *self
            .transport
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(transport);
        let cur = self.load();
        if cur.iter().any(|c| c.conversion.is_some()) {
            self.update(|r| {
                let crds: Vec<Arc<CompiledCrd>> = r.by_name.values().cloned().collect();
                for c in crds {
                    if c.conversion.is_some() {
                        let mut next = CompiledCrd::clone(&c);
                        self.attach_conversion(&mut next);
                        r.insert(Arc::new(next));
                    }
                }
            });
        }
    }

    /// Attaches the installed transport to `crd`'s webhook converter (a
    /// no-op for `strategy: None`). Without a transport the converter stays
    /// detached and every conversion through it fails closed.
    pub fn attach_conversion(&self, crd: &mut CompiledCrd) {
        let Some(conv) = crd.conversion.as_ref() else {
            return;
        };
        let transport = self
            .transport
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let same = match (&conv.transport, &transport) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            crd.conversion = Some(Arc::new(WebhookConverter {
                transport,
                ..WebhookConverter::clone(conv)
            }));
        }
    }

    /// Inserts or replaces a compiled CRD; returns the new snapshot.
    pub fn upsert(&self, mut crd: CompiledCrd) -> Arc<TypeRegistry> {
        self.attach_conversion(&mut crd);
        let crd = Arc::new(crd);
        self.update(|r| r.insert(Arc::clone(&crd)))
    }

    /// Removes the CRD `name`; returns the new snapshot (unchanged
    /// generation when it was absent).
    pub fn remove(&self, name: &str) -> Arc<TypeRegistry> {
        let cur = self.load();
        if cur.get(name).is_none() {
            return cur;
        }
        self.update(|r| {
            r.remove(name);
        })
    }

    /// Applies every upsert and removal in **one** swap (one generation);
    /// returns the new snapshot (the current one when there is nothing to
    /// do).
    pub fn apply(&self, upserts: Vec<CompiledCrd>, removes: &[String]) -> Arc<TypeRegistry> {
        if upserts.is_empty() && removes.is_empty() {
            return self.load();
        }
        let upserts: Vec<Arc<CompiledCrd>> = upserts
            .into_iter()
            .map(|mut c| {
                self.attach_conversion(&mut c);
                Arc::new(c)
            })
            .collect();
        self.update(|r| {
            for n in removes {
                r.remove(n);
            }
            for c in &upserts {
                r.insert(Arc::clone(c));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apiextensions::CustomResourceDefinitionNames;

    fn crd(name: &str, plural: &str, established: bool) -> CompiledCrd {
        CompiledCrd {
            name: name.to_owned(),
            uid: String::new(),
            key: crate::crd_key(name),
            mod_rev: 1,
            generation: 1,
            group: "example.com".to_owned(),
            names: CustomResourceDefinitionNames {
                plural: plural.to_owned(),
                kind: "Widget".to_owned(),
                ..CustomResourceDefinitionNames::default()
            },
            spec_plural: plural.to_owned(),
            namespaced: true,
            versions: Vec::new(),
            storage_version: "v1".to_owned(),
            established,
            terminating: false,
            conversion: None,
            input_digest: None,
        }
    }

    #[test]
    fn swap_publishes_new_snapshots_without_disturbing_readers() {
        let reg = CrdRegistry::new();
        let before = reg.load();
        assert_eq!(before.generation(), 0);
        reg.upsert(crd("widgets.example.com", "widgets", true));
        let after = reg.load();
        assert!(before.is_empty(), "old snapshot is frozen");
        assert_eq!(after.generation(), 1);
        assert!(after.by_resource("example.com", "widgets").is_some());
        assert!(
            after.resolve("example.com", "v1", "widgets").is_none(),
            "no served version"
        );
        assert_eq!(after.group("example.com").count(), 1);
        reg.upsert(crd("widgets.example.com", "widgets", false));
        assert_eq!(reg.load().group("example.com").count(), 0);
        let gone = reg.remove("widgets.example.com");
        assert!(gone.is_empty());
        assert_eq!(gone.generation(), 3);
        assert_eq!(reg.remove("widgets.example.com").generation(), 3);
        // One swap for a batch.
        let snap = reg.apply(
            vec![
                crd("a.example.com", "as", true),
                crd("b.example.com", "bs", true),
            ],
            &[],
        );
        assert_eq!(snap.generation(), 4);
        assert_eq!(snap.len(), 2);
        let snap = reg.apply(Vec::new(), &["a.example.com".to_owned()]);
        assert_eq!(snap.generation(), 5);
        assert!(snap.by_resource("example.com", "as").is_none());
        assert!(snap.by_resource("example.com", "bs").is_some());
        assert_eq!(reg.apply(Vec::new(), &[]).generation(), 5);
    }
}
