//! Epoch-swept `SymId(u32)` string interner (ADR-015).
//!
//! Every namespace, name, label key and label value becomes a 4-byte [`SymId`].
//! Symbols are reclaimed by an epoch sweep instead of refcounts: owners call
//! [`SymbolTable::touch`] (mark) for every symbol they still reference, then
//! [`SymbolTable::sweep`] frees symbols not touched in the current epoch and recycles
//! their ids.

use std::collections::HashMap;
use std::fmt;

/// Interned string handle. `SymId(0)` is reserved for the empty string.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
#[repr(transparent)]
pub struct SymId(pub u32);

impl SymId {
    /// The empty string (always interned, never swept).
    pub const EMPTY: SymId = SymId(0);
}

impl fmt::Display for SymId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

#[derive(Debug)]
struct Slot {
    text: Option<Box<str>>,
    epoch: u64,
}

/// String interner with epoch-based reclamation.
#[derive(Debug)]
pub struct SymbolTable {
    by_text: HashMap<Box<str>, SymId>,
    slots: Vec<Slot>,
    free: Vec<u32>,
    epoch: u64,
}

impl Default for SymbolTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SymbolTable {
    /// New table containing only [`SymId::EMPTY`].
    pub fn new() -> Self {
        let mut by_text = HashMap::new();
        by_text.insert(Box::<str>::from(""), SymId::EMPTY);
        SymbolTable { by_text, slots: vec![Slot { text: Some("".into()), epoch: u64::MAX }], free: Vec::new(), epoch: 0 }
    }

    /// Intern `s`, marking it live in the current epoch.
    pub fn intern(&mut self, s: &str) -> SymId {
        if let Some(&id) = self.by_text.get(s) {
            self.touch(id);
            return id;
        }
        let text: Box<str> = s.into();
        let id = if let Some(idx) = self.free.pop() {
            let slot = &mut self.slots[idx as usize];
            slot.text = Some(text.clone());
            slot.epoch = self.epoch;
            SymId(idx)
        } else {
            let idx = u32::try_from(self.slots.len()).expect("SymId space exhausted");
            self.slots.push(Slot { text: Some(text.clone()), epoch: self.epoch });
            SymId(idx)
        };
        self.by_text.insert(text, id);
        id
    }

    /// Look up without interning.
    pub fn lookup(&self, s: &str) -> Option<SymId> {
        self.by_text.get(s).copied()
    }

    /// Resolve an id to its string (`None` if swept / never allocated).
    pub fn resolve(&self, id: SymId) -> Option<&str> {
        self.slots.get(id.0 as usize).and_then(|s| s.text.as_deref())
    }

    /// Mark `id` live in the current epoch.
    pub fn touch(&mut self, id: SymId) {
        if id == SymId::EMPTY {
            return;
        }
        if let Some(slot) = self.slots.get_mut(id.0 as usize) {
            if slot.text.is_some() {
                slot.epoch = self.epoch;
            }
        }
    }

    /// Start a new mark epoch. Returns the new epoch number.
    pub fn advance_epoch(&mut self) -> u64 {
        self.epoch += 1;
        self.epoch
    }

    /// Current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Free every symbol not touched/interned during the current epoch.
    /// Returns the number of symbols reclaimed.
    pub fn sweep(&mut self) -> usize {
        let mut freed = 0;
        for (idx, slot) in self.slots.iter_mut().enumerate().skip(1) {
            if slot.text.is_some() && slot.epoch < self.epoch {
                let text = slot.text.take().expect("checked above");
                self.by_text.remove(&text);
                self.free.push(idx as u32);
                freed += 1;
            }
        }
        freed
    }

    /// Number of live symbols (including the empty string).
    pub fn len(&self) -> usize {
        self.by_text.len()
    }

    /// Always `false` (the empty string is permanently interned).
    pub fn is_empty(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intern_resolve_and_sweep() {
        let mut t = SymbolTable::new();
        let a = t.intern("default");
        let b = t.intern("kube-system");
        assert_eq!(t.intern("default"), a);
        assert_eq!(t.resolve(a), Some("default"));
        t.advance_epoch();
        t.touch(a);
        assert_eq!(t.sweep(), 1);
        assert_eq!(t.resolve(b), None);
        assert_eq!(t.lookup("kube-system"), None);
        let c = t.intern("monitoring");
        assert_eq!(c, b, "freed id is recycled");
        assert_eq!(t.resolve(SymId::EMPTY), Some(""));
    }
}
