//! Persistent copy-on-write B+tree keyed by storage key (ADR-001 / ADR-013).
//!
//! * Every node is an immutable `Arc<Node>`; a write path-copies `O(log_B N)` nodes
//!   via [`Arc::make_mut`] and shares every untouched subtree with older snapshots,
//!   so publishing a snapshot is one `Arc` clone and readers never block writers.
//! * Leaves hold `Arc<KvEntry>`: the canonical value buffer is shared between the
//!   live tree, the [`crate::DeltaRing`] and every watcher queue (single buffer).
//! * Internal nodes carry per-child subtree item counts (augmented B-tree) so
//!   `remaining_item_count` for chunked `LIST` is `O(log N)` via [`Tree::rank`].
//! * Underfull nodes are merged with a neighbour when they drop below `MAX / 4`
//!   entries and the merged node fits, keeping depth logarithmic under churn.

use std::ops::Bound;
use std::sync::Arc;

use bytes::Bytes;
use rk_store_api::KvEntry;

/// Maximum entries per leaf / children per internal node.
pub(crate) const MAX: usize = 32;
/// Nodes smaller than this try to merge with a neighbour.
const MIN: usize = MAX / 4;
/// Target fill per leaf / internal node during sorted bulk load (75% full:
/// 50% denser than sequential `upsert` splits while leaving 8 slots of headroom
/// for post-recovery inserts before splitting).
const BULK_FILL: usize = 24;

#[derive(Clone, Debug)]
struct Child {
    /// Smallest key in the subtree.
    min: Bytes,
    /// Number of entries in the subtree.
    count: usize,
    node: Arc<Node>,
}

#[derive(Clone, Debug)]
enum Node {
    Leaf(Vec<Arc<KvEntry>>),
    Internal(Vec<Child>),
}

#[cfg(test)]
thread_local! {
    /// Test-only: `Bytes` clones made by [`Node::min_key`] on this thread.
    pub(crate) static MIN_KEY_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Node {
    fn min_key(&self) -> Bytes {
        #[cfg(test)]
        MIN_KEY_CLONES.with(|c| c.set(c.get() + 1));
        match self {
            Node::Leaf(v) => v.first().map(|e| e.key.clone()).unwrap_or_default(),
            Node::Internal(c) => c.first().map(|c| c.min.clone()).unwrap_or_default(),
        }
    }

    fn width(&self) -> usize {
        match self {
            Node::Leaf(v) => v.len(),
            Node::Internal(c) => c.len(),
        }
    }
}

/// Index of the child whose key range contains `key` (last child with `min <= key`).
#[inline]
fn child_index(children: &[Child], key: &[u8]) -> usize {
    children
        .partition_point(|c| c.min.as_ref() <= key)
        .saturating_sub(1)
}

#[inline]
fn leaf_search(v: &[Arc<KvEntry>], key: &[u8]) -> Result<usize, usize> {
    v.binary_search_by(|e| e.key.as_ref().cmp(key))
}

/// An immutable, cheaply clonable ordered map `key -> Arc<KvEntry>`.
#[derive(Clone, Debug)]
pub(crate) struct Tree {
    root: Arc<Node>,
    len: usize,
}

impl Default for Tree {
    fn default() -> Self {
        Tree {
            root: Arc::new(Node::Leaf(Vec::new())),
            len: 0,
        }
    }
}

impl Tree {
    /// Number of live keys.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Point lookup.
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Arc<KvEntry>> {
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(v) => return leaf_search(v, key).ok().and_then(|i| v.get(i)),
                Node::Internal(c) => {
                    let child = c.get(child_index(c, key))?;
                    node = &child.node;
                }
            }
        }
    }

    /// Insert or replace; returns the replaced entry.
    pub(crate) fn upsert(&mut self, entry: Arc<KvEntry>) -> Option<Arc<KvEntry>> {
        let (replaced, split) = upsert(&mut self.root, entry);
        if let Some(right) = split {
            let left = self.root.clone();
            let left_count = self.len + usize::from(replaced.is_none()) - right.count;
            self.root = Arc::new(Node::Internal(vec![
                Child {
                    min: left.min_key(),
                    count: left_count,
                    node: left,
                },
                right,
            ]));
        }
        if replaced.is_none() {
            self.len += 1;
        }
        replaced
    }

    /// Remove `key`; returns the removed entry. Absent keys never copy any node.
    #[cfg(test)]
    pub(crate) fn remove(&mut self, key: &[u8]) -> Option<Arc<KvEntry>> {
        self.get(key)?;
        self.remove_present(key)
    }

    /// [`Self::remove`] for a key known to be present (the caller already
    /// resolved it): skips the preflight lookup, so a delete walks the tree once
    /// instead of twice. An absent key would still be a no-op result, but may
    /// have path-copied nodes on the way down: only call with a live key.
    pub(crate) fn remove_present(&mut self, key: &[u8]) -> Option<Arc<KvEntry>> {
        let removed = remove(&mut self.root, key)?;
        self.len -= 1;
        self.collapse();
        Some(removed)
    }

    /// Collapse single-child / empty roots back to the minimal shape.
    fn collapse(&mut self) {
        loop {
            let collapse = match &*self.root {
                Node::Internal(c) => match c.as_slice() {
                    [only] => Some(only.node.clone()),
                    [] => {
                        // PERF-ALLOW(hot-loop-alloc): terminal empty-root reset exits loop immediately (Vec::new() allocates 0 bytes)
                        self.root = Arc::new(Node::Leaf(Vec::new()));
                        break;
                    }
                    _ => None,
                },
                Node::Leaf(_) => None,
            };
            match collapse {
                Some(n) => self.root = n,
                None => break,
            }
        }
    }

    /// Select the value at an in-order rank using the same subtree counts
    /// as pagination. No key materialization or iteration over earlier leaves.
    pub(crate) fn value_len_at_rank(&self, mut rank: usize) -> Option<usize> {
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(entries) => return entries.get(rank).map(|entry| entry.value.len()),
                Node::Internal(children) => {
                    let child = children.iter().find(|child| {
                        if rank < child.count {
                            return true;
                        }
                        rank -= child.count;
                        false
                    })?;
                    node = &child.node;
                }
            }
        }
    }

    /// Number of keys `< key` (or `<= key` when `inclusive`).
    pub(crate) fn rank(&self, key: &[u8], inclusive: bool) -> usize {
        let mut node = &*self.root;
        let mut acc = 0;
        loop {
            match node {
                Node::Leaf(v) => {
                    // The bound kind is fixed for the whole descent: hoist the
                    // branch out of the per-element predicate.
                    let within = if inclusive {
                        v.partition_point(|e| e.key.as_ref() <= key)
                    } else {
                        v.partition_point(|e| e.key.as_ref() < key)
                    };
                    return acc + within;
                }
                Node::Internal(c) => {
                    let i = child_index(c, key);
                    let Some(child) = c.get(i) else {
                        return acc;
                    };
                    acc += c.iter().take(i).map(|c| c.count).sum::<usize>();
                    node = &child.node;
                }
            }
        }
    }

    /// Number of keys that sort before the exclusive end of `prefix`'s key range
    /// (`rank(prefix_end(prefix), false)`) without materializing the bound.
    pub(crate) fn rank_prefix_end(&self, prefix: &[u8]) -> usize {
        let mut node = &*self.root;
        let mut acc = 0;
        loop {
            match node {
                Node::Leaf(v) => {
                    return acc + v.partition_point(|e| before_prefix_end(e.key.as_ref(), prefix));
                }
                Node::Internal(c) => {
                    let i = c
                        .partition_point(|ch| before_prefix_end(ch.min.as_ref(), prefix))
                        .saturating_sub(1);
                    let Some(child) = c.get(i) else {
                        return acc;
                    };
                    acc += c.iter().take(i).map(|c| c.count).sum::<usize>();
                    node = &child.node;
                }
            }
        }
    }

    /// In-order iterator starting at `lo`.
    pub(crate) fn range_from(&self, lo: Bound<&[u8]>) -> Iter<'_> {
        let mut iter = Iter::new();
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(v) => {
                    let pos = match lo {
                        Bound::Unbounded => 0,
                        Bound::Included(k) => v.partition_point(|e| e.key.as_ref() < k),
                        Bound::Excluded(k) => v.partition_point(|e| e.key.as_ref() <= k),
                    };
                    iter.push((node, pos));
                    break;
                }
                Node::Internal(c) => {
                    let i = match lo {
                        Bound::Unbounded => 0,
                        Bound::Included(k) | Bound::Excluded(k) => child_index(c, k),
                    };
                    let Some(child) = c.get(i) else {
                        break;
                    };
                    iter.push((node, i + 1));
                    node = &child.node;
                }
            }
        }
        iter
    }

    /// Structural invariant check (tests): sorted keys, exact counts, uniform depth.
    #[cfg(test)]
    pub(crate) fn check(&self) {
        fn walk(
            n: &Node,
            lo: Option<&Bytes>,
            depth: usize,
            leaf_depth: &mut Option<usize>,
        ) -> (usize, Option<Bytes>) {
            match n {
                Node::Leaf(v) => {
                    assert!(v.len() <= MAX);
                    assert!(v.capacity() <= MAX, "leaf capacity {} > MAX", v.capacity());
                    for w in v.windows(2) {
                        assert!(w[0].key < w[1].key, "leaf keys sorted");
                    }
                    if let (Some(lo), Some(f)) = (lo, v.first()) {
                        assert!(f.key >= *lo);
                    }
                    match leaf_depth {
                        Some(d) => assert_eq!(*d, depth, "uniform depth"),
                        None => *leaf_depth = Some(depth),
                    }
                    (v.len(), v.last().map(|e| e.key.clone()))
                }
                Node::Internal(c) => {
                    assert!(c.len() <= MAX);
                    assert!(
                        c.capacity() <= MAX,
                        "internal capacity {} > MAX",
                        c.capacity()
                    );
                    let mut total = 0;
                    let mut last: Option<Bytes> = None;
                    for ch in c {
                        assert!(ch.count > 0, "no empty children");
                        assert_eq!(ch.min, ch.node.min_key(), "min key cached");
                        // ... and shares the live first entry's key buffer (never
                        // retains a replaced or removed entry's key).
                        let mut first = &*ch.node;
                        let first_key = loop {
                            match first {
                                Node::Leaf(v) => break v.first().map(|e| e.key.as_ptr()),
                                Node::Internal(cc) => match cc.first() {
                                    Some(f) => first = &f.node,
                                    None => break None,
                                },
                            }
                        };
                        assert_eq!(first_key, Some(ch.min.as_ptr()), "min shares key buffer");
                        if let Some(l) = &last {
                            assert!(ch.min > *l, "children ordered");
                        }
                        let (cnt, lst) = walk(&ch.node, Some(&ch.min), depth + 1, leaf_depth);
                        assert_eq!(cnt, ch.count, "augmented count");
                        total += cnt;
                        last = lst;
                    }
                    (total, last)
                }
            }
        }
        let mut d = None;
        let (n, _) = walk(&self.root, None, 0, &mut d);
        assert_eq!(n, self.len);
    }
}

const _: () = assert!(BULK_FILL + MIN - 1 <= MAX);

/// Finalizes a non-empty trailing group (`1..=BULK_FILL` items) onto `groups`,
/// merging an underfull (`< MIN`) tail into the previous group
/// (`BULK_FILL + MIN - 1 <= MAX`).
#[inline]
fn push_trailing_group<T>(groups: &mut Vec<Vec<T>>, cur: Vec<T>) {
    if cur.len() < MIN {
        if let Some(prev) = groups.last_mut() {
            prev.reserve_exact(cur.len());
            prev.extend(cur);
            return;
        }
    }
    groups.push(cur);
}

/// O(N) bottom-up B+tree builder for strictly ascending keys (checkpoint /
/// snapshot restore). Produces uniformly dense nodes (`BULK_FILL..=MAX` items,
/// every node `capacity <= MAX`) with zero binary searches and zero splits.
pub(crate) struct BulkBuilder {
    leaves: Vec<Vec<Arc<KvEntry>>>,
    cur: Vec<Arc<KvEntry>>,
    len: usize,
}

const _: () = assert!(core::mem::size_of::<BulkBuilder>() <= 64);

/// Packs one B+tree level of `Child` entries (`level.len() > MAX`) into parent
/// internal nodes of `BULK_FILL..=MAX` children.
fn pack_parent_level(level: Vec<Child>) -> Vec<Child> {
    let groups = level.len().div_ceil(BULK_FILL);
    let mut next_groups: Vec<Vec<Child>> = Vec::with_capacity(groups);
    let mut cur_group: Vec<Child> = Vec::with_capacity(BULK_FILL);
    for ch in level {
        if cur_group.len() == BULK_FILL {
            // PERF-ALLOW(hot-loop-alloc): one-time B+tree restore node allocation (1 Vec per 24 children)
            let full = std::mem::replace(&mut cur_group, Vec::with_capacity(BULK_FILL));
            next_groups.push(full);
        }
        cur_group.push(ch);
    }
    push_trailing_group(&mut next_groups, cur_group);
    let mut next_level: Vec<Child> = Vec::with_capacity(next_groups.len());
    for group in next_groups {
        let min = group.first().map(|c| c.min.clone()).unwrap_or_default();
        let count = group.iter().map(|c| c.count).sum();
        next_level.push(Child {
            min,
            count,
            node: Arc::new(Node::Internal(group)),
        });
    }
    next_level
}

impl BulkBuilder {
    pub(crate) fn new() -> Self {
        Self {
            leaves: Vec::new(),
            cur: Vec::new(),
            len: 0,
        }
    }

    /// Last inserted key (if any), for strict-order / duplicate detection.
    #[inline]
    pub(crate) fn last_key(&self) -> Option<&[u8]> {
        self.cur
            .last()
            .or_else(|| self.leaves.last().and_then(|l| l.last()))
            .map(|e| e.key.as_ref())
    }

    /// Appends an entry whose key is strictly greater than [`Self::last_key`].
    #[inline]
    pub(crate) fn push_sorted(&mut self, entry: Arc<KvEntry>) {
        if self.cur.len() == BULK_FILL {
            let full = std::mem::replace(&mut self.cur, Vec::with_capacity(BULK_FILL));
            self.leaves.push(full);
        } else if self.cur.is_empty() {
            self.cur.reserve_exact(BULK_FILL);
        }
        self.cur.push(entry);
        self.len += 1;
    }

    /// Finalizes the accumulated sorted entries into a valid [`Tree`].
    pub(crate) fn finish(mut self) -> Tree {
        if self.cur.is_empty() {
            return Tree::default();
        }
        push_trailing_group(&mut self.leaves, self.cur);
        if self.leaves.len() == 1 {
            let only = self.leaves.pop().unwrap_or_default();
            return Tree {
                root: Arc::new(Node::Leaf(only)),
                len: self.len,
            };
        }
        let mut level: Vec<Child> = Vec::with_capacity(self.leaves.len());
        for leaf in self.leaves {
            let min = leaf.first().map(|e| e.key.clone()).unwrap_or_default();
            let count = leaf.len();
            level.push(Child {
                min,
                count,
                node: Arc::new(Node::Leaf(leaf)),
            });
        }
        while level.len() > MAX {
            level = pack_parent_level(level);
        }
        level.shrink_to_fit();
        Tree {
            root: Arc::new(Node::Internal(level)),
            len: self.len,
        }
    }
}

/// Insert `item` into `v` at `idx` (`v.len() < MAX`) without ever growing
/// `v.capacity()` above [`MAX`].
#[inline]
fn insert_bounded<T>(v: &mut Vec<T>, idx: usize, item: T) {
    if v.len() == v.capacity() {
        let target = v.capacity().saturating_mul(2).clamp(4, MAX);
        v.reserve_exact(target - v.len());
    }
    v.insert(idx, item);
}

/// Append `src` onto `dst` (`dst.len() + src.len() <= MAX`) without ever
/// growing `dst.capacity()` above [`MAX`].
#[inline]
fn extend_bounded<T: Clone>(dst: &mut Vec<T>, src: &[T]) {
    let need = dst.len() + src.len();
    if need > dst.capacity() {
        let target = dst.capacity().saturating_mul(2).max(need).min(MAX);
        dst.reserve_exact(target - dst.len());
    }
    dst.extend(src.iter().cloned());
}

/// Split a full (`v.len() == MAX`) node buffer while inserting `item` at `idx`
/// (`0..=MAX`), leaving `v` with `MAX / 2 + 1` items (capacity untouched,
/// `<= MAX`) and returning a new right half with `MAX / 2` items (capacity
/// `MAX / 2`, never growing `v` from `MAX` to `2 * MAX`).
fn split_and_insert<T>(v: &mut Vec<T>, idx: usize, item: T) -> Vec<T> {
    const HALF: usize = MAX / 2;
    debug_assert_eq!(v.len(), MAX);
    let mut right = Vec::with_capacity(HALF);
    if idx <= HALF {
        right.extend(v.drain(HALF..));
        v.insert(idx, item);
    } else {
        let split_at = HALF + 1;
        let mut tail = v.drain(split_at..);
        right.extend(tail.by_ref().take(idx - split_at));
        right.push(item);
        right.extend(tail);
    }
    right
}

fn upsert(node: &mut Arc<Node>, entry: Arc<KvEntry>) -> (Option<Arc<KvEntry>>, Option<Child>) {
    match Arc::make_mut(node) {
        Node::Leaf(v) => match leaf_search(v, &entry.key) {
            Ok(i) => (
                v.get_mut(i).map(|slot| std::mem::replace(slot, entry)),
                None,
            ),
            Err(i) => {
                if v.len() == MAX {
                    let right = split_and_insert(v, i, entry);
                    let min = right.first().map(|e| e.key.clone()).unwrap_or_default();
                    let count = right.len();
                    (
                        None,
                        Some(Child {
                            min,
                            count,
                            node: Arc::new(Node::Leaf(right)),
                        }),
                    )
                } else {
                    insert_bounded(v, i, entry);
                    (None, None)
                }
            }
        },
        Node::Internal(c) => {
            let i = child_index(c, &entry.key);
            let Some(child) = c.get_mut(i) else {
                return (None, None);
            };
            // The subtree's first entry (whose key `child.min` shares) changes only
            // when `entry` sorts at or before it: an insert in front (possible only
            // under the first child) or a replacement of that entry, which also
            // re-points `min` at the live key buffer. Any other write, including
            // a split (the left half keeps its first entry), leaves `min` as is.
            let refresh_min = entry.key.as_ref() <= child.min.as_ref();
            let (replaced, split) = upsert(&mut child.node, entry);
            if replaced.is_none() {
                child.count += 1;
            }
            if refresh_min {
                child.min = child.node.min_key();
            }
            let Some(right_child) = split else {
                return (replaced, None);
            };
            child.count -= right_child.count;
            if c.len() == MAX {
                let right = split_and_insert(c, i + 1, right_child);
                let min = right.first().map(|ch| ch.min.clone()).unwrap_or_default();
                let count = right.iter().map(|ch| ch.count).sum();
                (
                    replaced,
                    Some(Child {
                        min,
                        count,
                        node: Arc::new(Node::Internal(right)),
                    }),
                )
            } else {
                insert_bounded(c, i + 1, right_child);
                (replaced, None)
            }
        }
    }
}

fn remove(node: &mut Arc<Node>, key: &[u8]) -> Option<Arc<KvEntry>> {
    match Arc::make_mut(node) {
        Node::Leaf(v) => leaf_search(v, key).ok().map(|i| v.remove(i)),
        Node::Internal(c) => {
            let i = child_index(c, key);
            let child = c.get_mut(i)?;
            let removed = remove(&mut child.node, key)?;
            child.count -= 1;
            if child.count == 0 {
                c.remove(i);
            } else {
                // Only deleting the subtree's first entry can change `child.min`;
                // `maybe_merge` appends the right neighbour into the left, preserving
                // the surviving child's `min`.
                if removed.key.as_ref() == child.min.as_ref() {
                    child.min = child.node.min_key();
                }
                maybe_merge(c, i);
            }
            Some(removed)
        }
    }
}

/// Merge child `i` with a neighbour when it is underfull and the result fits.
fn maybe_merge(c: &mut Vec<Child>, i: usize) {
    let Some(cur_width) = c.get(i).map(|ch| ch.node.width()) else {
        return;
    };
    if cur_width >= MIN {
        return;
    }
    let (l, r) = if c
        .get(i + 1)
        .is_some_and(|next| cur_width + next.node.width() <= MAX)
    {
        (i, i + 1)
    } else if i > 0
        && c.get(i - 1)
            .is_some_and(|prev| prev.node.width() + cur_width <= MAX)
    {
        (i - 1, i)
    } else {
        return;
    };
    let (Some(left_node), Some(right_node)) = (c.get(l), c.get(r)) else {
        return;
    };
    if !matches!(
        (&*left_node.node, &*right_node.node),
        (Node::Leaf(_), Node::Leaf(_)) | (Node::Internal(_), Node::Internal(_))
    ) {
        debug_assert!(false, "B+tree leaves are at uniform depth");
        return;
    }
    let right = c.remove(r);
    let Some(left) = c.get_mut(l) else {
        return;
    };
    left.count += right.count;
    match (Arc::make_mut(&mut left.node), &*right.node) {
        (Node::Leaf(a), Node::Leaf(b)) => extend_bounded(a, b),
        (Node::Internal(a), Node::Internal(b)) => extend_bounded(a, b),
        _ => {}
    }
}

/// Inline iterator stack depth (covers trees up to `MIN^12` ~= 68B keys with
/// zero heap allocation).
const INLINE_STACK: usize = 12;

/// In-order iterator over a [`Tree`].
#[derive(Debug)]
pub(crate) struct Iter<'a> {
    inline: [Option<(&'a Node, usize)>; INLINE_STACK],
    depth: u8,
    overflow: Vec<(&'a Node, usize)>,
}

impl<'a> Iter<'a> {
    #[inline]
    fn new() -> Self {
        Iter {
            inline: [None; INLINE_STACK],
            depth: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, frame: (&'a Node, usize)) {
        let d = usize::from(self.depth);
        if let Some(slot) = self.inline.get_mut(d) {
            *slot = Some(frame);
            self.depth += 1;
        } else {
            self.push_overflow(frame);
        }
    }

    #[cold]
    #[inline(never)]
    fn push_overflow(&mut self, frame: (&'a Node, usize)) {
        self.overflow.push(frame);
    }

    #[inline]
    fn pop(&mut self) {
        if self.overflow.pop().is_none() && self.depth > 0 {
            self.depth -= 1;
            if let Some(slot) = self.inline.get_mut(usize::from(self.depth)) {
                *slot = None;
            }
        }
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut (&'a Node, usize)> {
        if let Some(top) = self.overflow.last_mut() {
            return Some(top);
        }
        let idx = usize::from(self.depth).checked_sub(1)?;
        self.inline.get_mut(idx).and_then(Option::as_mut)
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a Arc<KvEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let &mut (node, ref mut pos) = self.last_mut()?;
            match node {
                Node::Leaf(v) => {
                    if let Some(e) = v.get(*pos) {
                        *pos += 1;
                        return Some(e);
                    }
                    self.pop();
                }
                Node::Internal(c) => {
                    if let Some(child) = c.get(*pos) {
                        *pos += 1;
                        // Descend to the leftmost leaf of `child`.
                        let mut n = &*child.node;
                        loop {
                            match n {
                                Node::Leaf(_) => {
                                    self.push((n, 0));
                                    break;
                                }
                                Node::Internal(cc) => {
                                    self.push((n, 1));
                                    match cc.first() {
                                        Some(f) => n = &f.node,
                                        None => break,
                                    }
                                }
                            }
                        }
                    } else {
                        self.pop();
                    }
                }
            }
        }
    }
}

/// `key < prefix_end(prefix)` without building the bound: keys below `prefix` and
/// keys inside its range sort before the exclusive end; anything else is past it.
#[inline]
fn before_prefix_end(key: &[u8], prefix: &[u8]) -> bool {
    key < prefix || key.starts_with(prefix)
}

/// Exclusive upper bound of all keys starting with `prefix` (`None` = unbounded).
#[cfg(test)]
pub(crate) fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_store_api::Revision;
    use std::collections::BTreeMap;

    fn e(k: &str, v: u64) -> Arc<KvEntry> {
        Arc::new(KvEntry {
            key: Bytes::copy_from_slice(k.as_bytes()),
            value: Bytes::from(v.to_string()),
            create_rev: Revision(v),
            mod_rev: Revision(v),
            version: 1,
        })
    }

    /// Tiny deterministic PRNG (SplitMix64) so the crate needs no rand dependency.
    fn mix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn randomized_against_btreemap_with_snapshots() {
        for seed in 0..8u64 {
            let mut s = seed;
            let mut t = Tree::default();
            let mut model: BTreeMap<String, u64> = BTreeMap::new();
            let mut snaps: Vec<(Tree, BTreeMap<String, u64>)> = Vec::new();
            for step in 0..4000u64 {
                let k = format!("/k/{:05}", mix(&mut s) % 1500);
                if mix(&mut s).is_multiple_of(3) {
                    assert_eq!(
                        t.remove(k.as_bytes()).map(|e| e.mod_rev.0),
                        model.remove(&k)
                    );
                } else {
                    assert_eq!(
                        t.upsert(e(&k, step)).map(|e| e.mod_rev.0),
                        model.insert(k, step)
                    );
                }
                if step % 500 == 0 {
                    snaps.push((t.clone(), model.clone()));
                }
            }
            t.check();
            // Older snapshots are untouched by later writes (CoW).
            for (snap, m) in &snaps {
                snap.check();
                let got: Vec<(String, u64)> = snap
                    .range_from(Bound::Unbounded)
                    .map(|e| (String::from_utf8(e.key.to_vec()).unwrap(), e.mod_rev.0))
                    .collect();
                let want: Vec<(String, u64)> = m.iter().map(|(k, v)| (k.clone(), *v)).collect();
                assert_eq!(got, want);
            }
            // rank / range_from agree with the model.
            for probe in ["/k/", "/k/00000", "/k/00750", "/k/00750x", "/k/01499", "/l"] {
                let p = probe.as_bytes();
                assert_eq!(
                    t.rank(p, false),
                    model
                        .range::<str, _>((Bound::Unbounded, Bound::Excluded(probe)))
                        .count()
                );
                assert_eq!(
                    t.rank(p, true),
                    model
                        .range::<str, _>((Bound::Unbounded, Bound::Included(probe)))
                        .count()
                );
                // Virtual prefix end agrees with the materialized bound.
                let end = prefix_end(p).expect("probe prefix has an end bound");
                assert_eq!(
                    t.rank_prefix_end(p),
                    model
                        .range::<str, _>((
                            Bound::Unbounded,
                            Bound::Excluded(std::str::from_utf8(&end).unwrap())
                        ))
                        .count()
                );
                let first = t
                    .range_from(Bound::Excluded(p))
                    .next()
                    .map(|e| e.key.clone());
                let want = model
                    .range::<str, _>((Bound::Excluded(probe), Bound::Unbounded))
                    .next()
                    .map(|(k, _)| k.clone());
                assert_eq!(first.map(|b| String::from_utf8(b.to_vec()).unwrap()), want);
            }
            // Unbounded prefix ends: every key sorts before them.
            assert_eq!(t.rank_prefix_end(b""), t.len());
            assert_eq!(t.rank_prefix_end(b"\xff\xff"), t.len());
            // Drain completely: tree collapses back to an empty leaf.
            let keys: Vec<String> = model.keys().cloned().collect();
            for k in keys {
                assert!(t.remove(k.as_bytes()).is_some());
            }
            assert_eq!(t.len(), 0);
            t.check();
            assert!(t.range_from(Bound::Unbounded).next().is_none());
        }
    }

    #[test]
    fn prefix_end_cases() {
        assert_eq!(prefix_end(b"/a/"), Some(b"/a0".to_vec()));
        assert_eq!(prefix_end(b"a\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_end(b"\xff\xff"), None);
        assert_eq!(prefix_end(b""), None);
    }

    /// Measurement probe (crate-perf round 2, `Tree::upsert`): `Bytes` clones of
    /// child min keys during 10k replacing upserts into a 10k-key tree. Refreshing
    /// every child min on the path costs one clone per internal level per write.
    #[test]
    fn probe_upsert_min_key_clones() {
        let mut t = Tree::default();
        for i in 0..10_000u64 {
            assert!(t.upsert(e(&format!("/k/{i:05}"), i)).is_none());
        }
        let clones = || MIN_KEY_CLONES.with(std::cell::Cell::get);
        let base = clones();
        let mut s = 7u64;
        for step in 0..10_000u64 {
            let k = format!("/k/{:05}", mix(&mut s) % 10_000);
            assert!(t.upsert(e(&k, step)).is_some());
        }
        let n = clones() - base;
        t.check();
        assert_eq!(t.len(), 10_000);
        const UPSERT_MIN_KEY_CLONES_BUDGET: usize = 680;
        assert!(
            n <= UPSERT_MIN_KEY_CLONES_BUDGET,
            "UPSERT_MIN_KEY_CLONES measured {n}"
        );
    }

    /// Skipping the per-level min refresh keeps every cached child min equal to
    /// (and sharing the key buffer of) its subtree's live first entry: descending
    /// inserts in front of every subtree, replacements of first entries, removals
    /// and splits, checked against the full structural walk every few steps.
    #[test]
    fn upsert_keeps_child_min_keys_exact_under_front_inserts_and_replacements() {
        let mut s = 11u64;
        let mut t = Tree::default();
        let mut model: BTreeMap<String, u64> = BTreeMap::new();
        for step in 0..6000u64 {
            // Phase 1 inserts strictly descending keys (always a new minimum);
            // later phases mix replacements, front inserts and removals.
            let k = if step < 1500 {
                format!("/k/{:05}", 20_000 - step)
            } else {
                format!("/k/{:05}", mix(&mut s) % 22_000)
            };
            let first = model.keys().next().cloned();
            match mix(&mut s) % 4 {
                0 if step >= 1500 => {
                    assert_eq!(
                        t.remove(k.as_bytes()).map(|e| e.mod_rev.0),
                        model.remove(&k)
                    );
                }
                1 if step >= 1500 => {
                    // Replace the current first entry.
                    if let Some(f) = first {
                        assert_eq!(
                            t.upsert(e(&f, step)).map(|e| e.mod_rev.0),
                            model.insert(f, step)
                        );
                    }
                }
                _ => {
                    assert_eq!(
                        t.upsert(e(&k, step)).map(|e| e.mod_rev.0),
                        model.insert(k, step)
                    );
                }
            }
            if step % 97 == 0 {
                t.check();
            }
        }
        t.check();
        let got: Vec<(String, u64)> = t
            .range_from(Bound::Unbounded)
            .map(|e| (String::from_utf8(e.key.to_vec()).unwrap(), e.mod_rev.0))
            .collect();
        let want: Vec<(String, u64)> = model.into_iter().collect();
        assert_eq!(got, want);
    }

    #[test]
    fn absent_remove_does_not_copy() {
        let mut t = Tree::default();
        for i in 0..100 {
            t.upsert(e(&format!("k{i:03}"), i));
        }
        let before = t.clone();
        assert!(t.remove(b"nope").is_none());
        assert!(Arc::ptr_eq(&before.root, &t.root));
    }

    #[test]
    fn split_never_exceeds_max_capacity_and_iter_uses_inline_stack() {
        let mut t = Tree::default();
        // Ascending, descending, and interleaved inserts across multiple internal splits.
        for i in 0..4_000u64 {
            t.upsert(e(&format!("/a/{i:05}"), i));
        }
        let snap = t.clone();
        // Post-snapshot writes trigger `Arc::make_mut` clones of 17-entry nodes.
        for i in (0..4_000u64).rev() {
            t.upsert(e(&format!("/b/{i:05}"), i));
        }
        t.check();
        snap.check();

        let mut it = t.range_from(Bound::Unbounded);
        let mut count = 0usize;
        while it.next().is_some() {
            count += 1;
            assert_eq!(it.overflow.capacity(), 0, "inline stack must not allocate");
        }
        assert_eq!(count, 8_000);
        assert_eq!(it.depth, 0);
    }

    #[test]
    fn remove_skips_min_key_clone_when_non_min_removed() {
        let mut t = Tree::default();
        for i in 0..200u64 {
            t.upsert(e(&format!("/k/{i:04}"), i));
        }
        MIN_KEY_CLONES.with(|c| c.set(0));
        // Removing a key strictly greater than every child's `min` (e.g. the last key)
        // never refreshes any child's `min_key`.
        assert!(t.remove(b"/k/0199").is_some());
        assert_eq!(MIN_KEY_CLONES.with(std::cell::Cell::get), 0);
        // Removing the very first key refreshes `min_key` along the left spine.
        assert!(t.remove(b"/k/0000").is_some());
        assert!(MIN_KEY_CLONES.with(std::cell::Cell::get) > 0);
        t.check();
    }

    #[test]
    fn bulk_builder_passes_invariants_across_sizes_and_subsequent_mutations() {
        for &n in &[
            0usize,
            1,
            7,
            8,
            23,
            24,
            25,
            31,
            32,
            33,
            50,
            575,
            576,
            577,
            MAX * BULK_FILL,
            (MAX + 1) * BULK_FILL,
            1500,
        ] {
            let mut b = BulkBuilder::new();
            for i in 0..n {
                b.push_sorted(e(&format!("/k/{i:05}"), (i + 1) as u64));
            }
            let mut t = b.finish();
            t.check();
            assert_eq!(t.len(), n);
            for i in 0..n {
                let k = format!("/k/{i:05}");
                let got = t.get(k.as_bytes()).expect("key present");
                assert_eq!(got.mod_rev.get(), (i + 1) as u64);
                assert_eq!(t.rank(k.as_bytes(), false), i);
            }
            if n > 0 {
                // Verify post-recovery mutations preserve every invariant.
                t.upsert(e("/k/00000", 999_999));
                t.upsert(e("/k/99999", 1_000_000));
                assert!(t.remove(b"/k/00000").is_some());
                t.check();
            }
        }
    }

    #[test]
    fn bulk_builder_node_shapes_at_fill_and_height_boundaries() {
        let build = |n: usize| {
            let mut b = BulkBuilder::new();
            for i in 0..n {
                b.push_sorted(e(&format!("/k/{i:05}"), (i + 1) as u64));
            }
            let t = b.finish();
            t.check();
            t
        };
        let internal_child_lens = |t: &Tree| -> Vec<usize> {
            match &*t.root {
                Node::Internal(c) => c
                    .iter()
                    .map(|ch| match &*ch.node {
                        Node::Internal(cc) => cc.len(),
                        Node::Leaf(v) => v.len(),
                    })
                    .collect(),
                Node::Leaf(_) => panic!("expected internal root"),
            }
        };

        // Leaf trailing-group boundary: 24 + 7 (< MIN) merges to 1 leaf; 24 + 8 (== MIN) stays 2.
        assert!(matches!(&*build(31).root, Node::Leaf(v) if v.len() == 31));
        assert_eq!(internal_child_lens(&build(32)), vec![BULK_FILL, MIN]);

        // Height boundary: MAX leaves (768) stays depth-1; MAX + 1 leaves (792) promotes to depth-2.
        let t768 = build(MAX * BULK_FILL);
        assert!(
            matches!(&*t768.root, Node::Internal(c) if c.len() == MAX && matches!(&*c[0].node, Node::Leaf(_)))
        );
        let t792 = build((MAX + 1) * BULK_FILL);
        assert!(
            matches!(&*t792.root, Node::Internal(c) if c.len() == 2 && matches!(&*c[0].node, Node::Internal(_)))
        );

        // Internal trailing-group boundary: 55 leaves (24 + 24 + 7) -> [24, 31];
        // 56 leaves (24 + 24 + 8) -> [24, 24, 8].
        assert_eq!(
            internal_child_lens(&build(55 * BULK_FILL)),
            vec![BULK_FILL, BULK_FILL + MIN - 1]
        );
        assert_eq!(
            internal_child_lens(&build(56 * BULK_FILL)),
            vec![BULK_FILL, BULK_FILL, MIN]
        );
    }
}
