//! Linear-time `O(n · m)` Thompson NFA regular expression engine for CEL `matches()`
//! and `regex.*` extensions.
//!
//! Zero external dependencies (`regex` crate is banned in Tier-0 hot kernels by
//! `cargo xtask dep-lint`), `#![forbid(unsafe_code)]`, bounded compile-time state
//! count, and guaranteed linear-time simulation (zero catastrophic backtracking /
//! zero ReDoS).

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

use crate::cost::{CostTracker, DEFAULT_RUNTIME_COST_BUDGET};
use crate::error::{CelError, CelErrorKind, err_cold, err_msg1};

/// Maximum flat dead-state bitset size in bits (`512 KiB`); larger inputs fall back to a sparse set.
const MAX_DEAD_BITSET_BITS: usize = 512 * 1024 * 8;

/// Maximum pattern byte length accepted by [`NfaRegex::compile`].
pub const MAX_REGEX_BYTES: usize = 4096;
/// Maximum compiled NFA state count (bounds memory and `O(n · m)` factor).
pub const MAX_REGEX_STATES: usize = 4096;
/// Maximum AST compilation work steps (prevents exponential expansion on zero-state repeats).
const MAX_COMPILE_WORK: usize = MAX_REGEX_STATES * 4;
/// Maximum bounded repetition count `{n,m}` expansion.
const MAX_REPEAT_COUNT: usize = 512;
/// Maximum group nesting depth.
const MAX_GROUP_DEPTH: usize = 64;
/// Maximum number of live capture groups allowed in a compiled regex.
pub const MAX_CAPTURE_GROUPS: u16 = 64;

const FLAG_CASE_INSENSITIVE: u8 = 1 << 0;
const FLAG_DOT_MATCHES_NL: u8 = 1 << 1;
const FLAG_MULTILINE: u8 = 1 << 2;

/// Character class predicate stored compactly inside the NFA (12 B, `Copy`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CharMatcher {
    Literal(char),
    LiteralFold(char),
    AnyExceptNl,
    Any,
    Class {
        start: u32,
        len: u16,
        negated: bool,
        case_insensitive: bool,
    },
}

/// AST-level character matcher owning parsed class ranges prior to flattening into [`NfaRegex::class_ranges`].
#[derive(Clone, Debug, Eq, PartialEq)]
enum AstCharMatcher {
    Literal(char),
    LiteralFold(char),
    AnyExceptNl,
    Any,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        case_insensitive: bool,
    },
}

impl CharMatcher {
    fn matches(self, ch: char, class_ranges: &[(char, char)]) -> bool {
        match self {
            Self::Literal(c) => ch == c,
            Self::LiteralFold(c) => fold_ascii(ch) == fold_ascii(c),
            Self::AnyExceptNl => ch != '\n',
            Self::Any => true,
            Self::Class {
                start,
                len,
                negated,
                case_insensitive,
            } => {
                let start = start as usize;
                let end = start.saturating_add(usize::from(len));
                let ranges = class_ranges.get(start..end).unwrap_or(&[]);
                let target = if case_insensitive { fold_ascii(ch) } else { ch };
                let mut hit = false;
                for &(lo, hi) in ranges {
                    if case_insensitive {
                        let lo_f = fold_ascii(lo);
                        let hi_f = fold_ascii(hi);
                        if (lo_f..=hi_f).contains(&target) || (lo..=hi).contains(&ch) {
                            hit = true;
                            break;
                        }
                    } else if (lo..=hi).contains(&target) {
                        hit = true;
                        break;
                    }
                }
                if negated { !hit } else { hit }
            }
        }
    }
}

#[inline]
const fn fold_ascii(c: char) -> char {
    if c.is_ascii_uppercase() {
        c.to_ascii_lowercase()
    } else {
        c
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum AnchorKind {
    StartText,
    EndText,
    StartLine,
    EndLine,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Copy, Clone, Debug)]
enum NfaState {
    Match,
    Split(u32, u32),
    Jump(u32),
    Anchor(AnchorKind, u32),
    Char(CharMatcher, u32),
    Save(u16, u32),
}

const _: () = assert!(core::mem::size_of::<NfaState>() <= 16);

/// Capture group byte ranges `(start, end)` for a single match (index 0 = full match).
pub(crate) type CaptureGroups = Vec<Option<(usize, usize)>>;

/// Immutable, `Send + Sync` compiled Thompson NFA regular expression.
#[derive(Clone, Debug)]
pub struct NfaRegex {
    states: Box<[NfaState]>,
    class_ranges: Box<[(char, char)]>,
    start: u32,
    anchored_start: bool,
    capture_groups: u16,
}

const _: () = assert!(core::mem::size_of::<NfaRegex>() <= 40);

/// Maximum retained byte capacity for any individual pooled scratch buffer (`AGENTS.md` §3(4)).
const MAX_SCRATCH_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct NfaScratchInner {
    curr: Vec<u32>,
    next: Vec<u32>,
    marks: Vec<u32>,
    epoch: u32,
    stack: Vec<u32>,
    capture_vm: CaptureVm,
}

impl NfaScratchInner {
    fn reset_if_large(&mut self) {
        self.curr.clear();
        self.next.clear();
        self.stack.clear();
        if self.curr.capacity() > 4096 {
            self.curr = Vec::new();
        }
        if self.next.capacity() > 4096 {
            self.next = Vec::new();
        }
        if self.marks.capacity() > 8192 {
            self.marks = Vec::new();
            self.epoch = 0;
        }
        if self.stack.capacity() > 4096 {
            self.stack = Vec::new();
        }
        self.capture_vm.reset_if_large();
    }
}

/// Reusable simulation scratch space to eliminate allocations across repeated matches
/// and PikeVM capture searches. Lazily boxed so `EvalScratch` stays compact (`<= 32 B`)
/// when rules do not invoke regexes.
#[derive(Default)]
pub(crate) struct NfaScratch(Option<Box<NfaScratchInner>>);

impl NfaScratch {
    #[inline]
    fn inner_mut(&mut self) -> &mut NfaScratchInner {
        self.0
            .get_or_insert_with(|| Box::new(NfaScratchInner::default()))
    }

    pub(crate) fn reset_if_large(&mut self) {
        if let Some(inner) = self.0.as_deref_mut() {
            inner.reset_if_large();
        }
    }
}

impl NfaRegex {
    /// Compiles an RE2-compatible regular expression pattern into a linear-time NFA.
    pub fn compile(pattern: &str) -> Result<Self, CelError> {
        if pattern.len() > MAX_REGEX_BYTES {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "regular expression exceeds maximum pattern length",
            ));
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = RegexParser {
            chars: &chars,
            pos: 0,
            flags: 0,
            depth: 0,
        };
        let mut ast = parser.parse_alt()?;
        if parser.pos < chars.len() {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "unexpected ')' in regular expression",
            ));
        }
        let mut group_count = 0u16;
        assign_capture_groups(&mut ast, &mut group_count)?;
        let anchored_start = ast.is_start_anchored();
        let mut compiler = NfaCompiler {
            states: Vec::with_capacity(chars.len().saturating_mul(2).min(MAX_REGEX_STATES)),
            class_ranges: Vec::new(),
            work_steps: 0,
        };
        let end_match = compiler.push(NfaState::Match)?;
        let start = compiler.compile_node(&ast, end_match)?;
        Ok(Self {
            states: compiler.states.into_boxed_slice(),
            class_ranges: compiler.class_ranges.into_boxed_slice(),
            start,
            anchored_start,
            capture_groups: group_count,
        })
    }

    /// Returns the number of NFA states (used for static KEP-2876 cost estimation).
    #[must_use]
    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    /// Returns the number of `Split` states in this NFA (upper bound on per-step slot clones).
    #[must_use]
    pub(crate) fn split_count(&self) -> usize {
        self.states
            .iter()
            .filter(|s| matches!(s, NfaState::Split(_, _)))
            .count()
    }

    /// Returns the PikeVM capture slot vector length `(capture_groups + 1) * 2`.
    #[must_use]
    pub(crate) const fn capture_slot_count(&self) -> usize {
        (self.capture_groups as usize).saturating_add(1) * 2
    }

    /// Returns `true` if this NFA is anchored at the start of text (`^` / `\A`).
    #[must_use]
    pub(crate) const fn is_anchored_start(&self) -> bool {
        self.anchored_start
    }

    /// Returns `true` if `Match` is unconditionally reachable from `start` via only `Jump`/`Save`
    /// epsilon transitions (no `Char` or `Anchor` states), guaranteeing immediate match on step 0.
    #[must_use]
    pub(crate) fn matches_empty_unconditionally(&self) -> bool {
        let mut cur = self.start;
        for _ in 0..self.states.len() {
            match self.states.get(cur as usize) {
                Some(NfaState::Match) => return true,
                Some(NfaState::Jump(t) | NfaState::Save(_, t)) => cur = *t,
                _ => return false,
            }
        }
        false
    }

    /// Returns the number of live capture groups (excluding group 0 and dead `{0}` groups).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn capture_group_count(&self) -> u16 {
        self.capture_groups
    }

    /// Returns `true` if `text` contains any substring matching this regex (CEL `matches()`).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        let mut inner = NfaScratchInner::default();
        self.is_match_inner(text, &mut inner)
    }

    /// Returns `true` if `text` contains a match, reusing `scratch` (zero-alloc steady state).
    #[must_use]
    pub(crate) fn is_match_with_scratch(&self, text: &str, scratch: &mut NfaScratch) -> bool {
        self.is_match_inner(text, scratch.inner_mut())
    }

    fn is_match_inner(&self, text: &str, scratch: &mut NfaScratchInner) -> bool {
        let n_states = self.states.len();
        if scratch.marks.len() < n_states {
            scratch.marks.resize(n_states, 0);
        }
        scratch.curr.clear();
        scratch.next.clear();

        let bytes = text.as_bytes();
        let len = bytes.len();

        // Seed at byte offset 0.
        self.add_epsilon(scratch, self.start, 0, bytes, true);
        if self.has_match(&scratch.curr) {
            return true;
        }

        for (byte_idx, ch) in text.char_indices() {
            let next_byte_idx = byte_idx + ch.len_utf8();
            scratch.next.clear();
            self.bump_gen(scratch);

            // Advance existing active NFA threads across `ch`.
            let curr_len = scratch.curr.len();
            for i in 0..curr_len {
                let Some(&sid) = scratch.curr.get(i) else {
                    break;
                };
                if let Some(NfaState::Char(matcher, target)) = self.states.get(sid as usize) {
                    if matcher.matches(ch, &self.class_ranges) {
                        self.add_epsilon_into_next(scratch, *target, next_byte_idx, bytes);
                    }
                }
            }

            // For unanchored search, also start a fresh thread at `next_byte_idx`.
            if !self.anchored_start {
                self.add_epsilon_into_next(scratch, self.start, next_byte_idx, bytes);
            }

            core::mem::swap(&mut scratch.curr, &mut scratch.next);
            if self.has_match(&scratch.curr) {
                return true;
            }
            if scratch.curr.is_empty() && self.anchored_start {
                return false;
            }
        }

        // Check end-of-text transitions at `len` (already seeded after last char, or empty text).
        let _ = len;
        self.has_match(&scratch.curr)
    }

    /// Finds the leftmost-first match `(start_byte, end_byte)` and optional capture groups
    /// in guaranteed `O(n · m)` single-pass PikeVM time.
    #[must_use]
    pub fn find_captures(&self, text: &str) -> Option<Vec<Option<(usize, usize)>>> {
        let mut default_cost = CostTracker::new(DEFAULT_RUNTIME_COST_BUDGET);
        self.find_captures_from_metered(text, 0, Some(&mut default_cost))
            .unwrap_or(None)
    }

    /// Metered single-pass PikeVM leftmost-first match search starting at byte `start_offset`
    /// within the full original `text` (preserving `^`/`\A`/`\b` anchor semantics).
    pub(crate) fn find_captures_from_metered(
        &self,
        text: &str,
        start_offset: usize,
        cost: Option<&mut CostTracker>,
    ) -> Result<Option<CaptureGroups>, CelError> {
        let mut vm = CaptureVm::default();
        let mut failed = FailedStates::Empty;
        self.find_captures_with_vm(text, start_offset, cost, &mut vm, &mut failed, None)
    }

    /// Metered single-pass PikeVM leftmost-first match search reusing `scratch`'s pooled
    /// [`CaptureVm`] and capture-slot slab.
    pub(crate) fn find_captures_from_metered_with_scratch(
        &self,
        text: &str,
        start_offset: usize,
        cost: Option<&mut CostTracker>,
        scratch: &mut NfaScratch,
    ) -> Result<Option<CaptureGroups>, CelError> {
        let vm = &mut scratch.inner_mut().capture_vm;
        let mut failed = FailedStates::Empty;
        self.find_captures_with_vm(text, start_offset, cost, vm, &mut failed, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn find_captures_with_vm(
        &self,
        text: &str,
        start_offset: usize,
        mut cost: Option<&mut CostTracker>,
        vm: &mut CaptureVm,
        failed: &mut FailedStates,
        mut char_steps: Option<&mut usize>,
    ) -> Result<Option<CaptureGroups>, CelError> {
        let n_slots = usize::from(self.capture_groups).saturating_add(1) * 2;
        let slot_cost = (n_slots as u64).max(1);
        let states_cost = (self.states.len() as u64).max(1);
        if let Some(ref mut ct) = cost {
            ct.charge(states_cost.max(slot_cost))?;
        }
        if start_offset > text.len() || !text.is_char_boundary(start_offset) {
            return Ok(None);
        }
        if self.anchored_start && start_offset > 0 {
            return Ok(None);
        }

        let bytes = text.as_bytes();
        let n_states = self.states.len();
        vm.prepare(n_states, n_slots);

        let init_slot = vm.pool.alloc_start(start_offset);
        let start_epoch = vm.next_epoch();
        self.add_thread(
            &mut vm.curr,
            &mut vm.visited,
            &mut vm.eps_stack,
            &mut vm.pool,
            start_epoch,
            self.start,
            init_slot,
            start_offset,
            bytes,
            failed,
            cost.as_deref_mut(),
        )?;

        let mut best: Option<u32> = None;
        let mut bytes_scanned = 0u64;
        let tail = text.get(start_offset..).unwrap_or("");

        for (rel_idx, ch) in tail.char_indices() {
            let pos = start_offset + rel_idx;
            let next_pos = pos + ch.len_utf8();

            if let Some(ref mut steps) = char_steps {
                **steps = steps.saturating_add(1);
            }

            bytes_scanned = bytes_scanned.saturating_add(ch.len_utf8() as u64);
            if bytes_scanned >= 10 {
                let chunks = bytes_scanned / 10;
                bytes_scanned %= 10;
                if let Some(ref mut ct) = cost {
                    ct.charge(chunks.saturating_mul(states_cost))?;
                }
            }

            vm.next.clear();
            let epoch = vm.next_epoch();
            self.step_capture_char(
                vm,
                ch,
                pos,
                next_pos,
                epoch,
                bytes,
                failed,
                &mut best,
                cost.as_deref_mut(),
            )?;

            if best.is_none() {
                vm.lookahead_log.clear();
                if !self.anchored_start {
                    if let Some(ref mut ct) = cost {
                        ct.charge(slot_cost)?;
                    }
                    let start_slot = vm.pool.alloc_start(next_pos);
                    self.add_thread(
                        &mut vm.next,
                        &mut vm.visited,
                        &mut vm.eps_stack,
                        &mut vm.pool,
                        epoch,
                        self.start,
                        start_slot,
                        next_pos,
                        bytes,
                        failed,
                        cost.as_deref_mut(),
                    )?;
                }
            }

            core::mem::swap(&mut vm.curr, &mut vm.next);
            if vm.curr.is_empty() && (best.is_some() || self.anchored_start) {
                break;
            }
        }

        let eof_row_start = vm.lookahead_log.len();
        let mut idx = 0usize;
        while let Some(&t) = vm.curr.get(idx) {
            idx += 1;
            if matches!(self.states.get(t.state as usize), Some(NfaState::Match)) {
                if let Some(old_best) = best.replace(t.slot_id) {
                    vm.pool.free_slot(old_best);
                }
                vm.pool.set(t.slot_id, 1, text.len());
                vm.lookahead_log.drain(..eof_row_start);
                break;
            }
            vm.lookahead_log.push((text.len(), t.state));
            vm.pool.free_slot(t.slot_id);
        }
        for &t in vm.curr.get(idx..).unwrap_or(&[]) {
            vm.pool.free_slot(t.slot_id);
        }
        vm.curr.clear();

        // Every `(pos, state)` remaining in `lookahead_log` was strictly higher-priority than
        // the final `best` match and failed to reach `Match` anywhere in `text[pos..]`.
        // Memoizing them guarantees subsequent calls in `find_all_captures` never re-explore them.
        if best.is_some() && !vm.lookahead_log.is_empty() {
            failed.mark_all(&vm.lookahead_log, text.len(), n_states);
        }
        vm.lookahead_log.clear();

        let result = best.map(|id| slots_to_capture_groups(vm.pool.slice(id)));
        if let Some(id) = best {
            vm.pool.free_slot(id);
        }
        Ok(result)
    }

    /// Finds all non-overlapping matches `(start, end, captures)` in `text` with guaranteed
    /// `O(n · states)` total work (dead-state memoized across matches) and an internal default
    /// step cap (`DEFAULT_RUNTIME_COST_BUDGET`).
    #[must_use]
    pub fn find_all_captures(&self, text: &str, limit: usize) -> Vec<Vec<Option<(usize, usize)>>> {
        let mut default_cost = CostTracker::new(DEFAULT_RUNTIME_COST_BUDGET);
        self.find_all_captures_metered(text, limit, Some(&mut default_cost))
            .unwrap_or_default()
    }

    /// Metered non-overlapping match finder against the full original `text`, preserving
    /// `^`, `\A`, and `\b` anchor semantics across advancing offsets in `O(n · states)` total work.
    pub(crate) fn find_all_captures_metered(
        &self,
        text: &str,
        limit: usize,
        cost: Option<&mut CostTracker>,
    ) -> Result<Vec<CaptureGroups>, CelError> {
        let mut vm = CaptureVm::default();
        self.find_all_captures_inner(text, limit, cost, &mut vm, None)
    }

    /// Metered non-overlapping match finder reusing `scratch`'s pooled [`CaptureVm`].
    pub(crate) fn find_all_captures_metered_with_scratch(
        &self,
        text: &str,
        limit: usize,
        cost: Option<&mut CostTracker>,
        scratch: &mut NfaScratch,
    ) -> Result<Vec<CaptureGroups>, CelError> {
        let vm = &mut scratch.inner_mut().capture_vm;
        self.find_all_captures_inner(text, limit, cost, vm, None)
    }

    #[cfg(test)]
    pub(crate) fn find_all_captures_with_steps(
        &self,
        text: &str,
        limit: usize,
        cost: Option<&mut CostTracker>,
    ) -> Result<(Vec<CaptureGroups>, usize), CelError> {
        let mut steps = 0usize;
        let mut vm = CaptureVm::default();
        let out = self.find_all_captures_inner(text, limit, cost, &mut vm, Some(&mut steps))?;
        Ok((out, steps))
    }

    fn find_all_captures_inner(
        &self,
        text: &str,
        limit: usize,
        mut cost: Option<&mut CostTracker>,
        vm: &mut CaptureVm,
        mut char_steps: Option<&mut usize>,
    ) -> Result<Vec<CaptureGroups>, CelError> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        let len = text.len();
        let mut failed = FailedStates::Empty;
        while offset <= len && out.len() < limit {
            let Some(caps) = self.find_captures_with_vm(
                text,
                offset,
                cost.as_deref_mut(),
                vm,
                &mut failed,
                char_steps.as_deref_mut(),
            )?
            else {
                break;
            };
            let Some(Some((m_start, m_end))) = caps.first().copied() else {
                break;
            };
            out.push(caps);
            if m_end == m_start {
                if m_end >= len {
                    break;
                }
                // Advance by one UTF-8 scalar to avoid infinite loop on empty match.
                let step = text
                    .get(m_end..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                offset = m_end.saturating_add(step);
            } else {
                offset = m_end;
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn step_capture_char(
        &self,
        vm: &mut CaptureVm,
        ch: char,
        pos: usize,
        next_pos: usize,
        epoch: u32,
        bytes: &[u8],
        failed: &FailedStates,
        best: &mut Option<u32>,
        mut cost: Option<&mut CostTracker>,
    ) -> Result<(), CelError> {
        let row_start = vm.lookahead_log.len();
        let mut idx = 0usize;
        while let Some(&t) = vm.curr.get(idx) {
            idx += 1;
            match self.states.get(t.state as usize) {
                Some(NfaState::Match) => {
                    if let Some(old_best) = best.replace(t.slot_id) {
                        vm.pool.free_slot(old_best);
                    }
                    vm.pool.set(t.slot_id, 1, pos);
                    vm.lookahead_log.drain(..row_start);
                    break;
                }
                Some(NfaState::Char(matcher, target)) => {
                    vm.lookahead_log.push((pos, t.state));
                    if matcher.matches(ch, &self.class_ranges) {
                        self.add_thread(
                            &mut vm.next,
                            &mut vm.visited,
                            &mut vm.eps_stack,
                            &mut vm.pool,
                            epoch,
                            *target,
                            t.slot_id,
                            next_pos,
                            bytes,
                            failed,
                            cost.as_deref_mut(),
                        )?;
                    } else {
                        vm.pool.free_slot(t.slot_id);
                    }
                }
                _ => {
                    vm.pool.free_slot(t.slot_id);
                }
            }
        }
        for &t in vm.curr.get(idx..).unwrap_or(&[]) {
            vm.pool.free_slot(t.slot_id);
        }
        vm.curr.clear();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<NfaThread>,
        visited: &mut [u32],
        stack: &mut Vec<NfaThread>,
        pool: &mut SlotPool,
        epoch: u32,
        start_state: u32,
        slot_id: u32,
        pos: usize,
        bytes: &[u8],
        failed: &FailedStates,
        mut cost: Option<&mut CostTracker>,
    ) -> Result<(), CelError> {
        stack.clear();
        stack.push(NfaThread {
            state: start_state,
            slot_id,
        });
        while let Some(mut cur) = stack.pop() {
            let idx = cur.state as usize;
            let Some(mark) = visited.get_mut(idx) else {
                pool.free_slot(cur.slot_id);
                continue;
            };
            if *mark == epoch {
                pool.free_slot(cur.slot_id);
                continue;
            }
            *mark = epoch;
            match self.states.get(idx) {
                Some(NfaState::Split(a, b)) => {
                    let a_skip = visited.get(*a as usize).copied() == Some(epoch)
                        || (matches!(self.states.get(*a as usize), Some(NfaState::Char(_, _)))
                            && failed.is_dead(pos, *a));
                    let b_skip = visited.get(*b as usize).copied() == Some(epoch)
                        || (matches!(self.states.get(*b as usize), Some(NfaState::Char(_, _)))
                            && failed.is_dead(pos, *b));
                    match (a_skip, b_skip) {
                        (false, false) => {
                            if let Some(ref mut ct) = cost {
                                ct.charge((pool.stride as u64).max(1))?;
                            }
                            let b_slot = pool.clone_slot(cur.slot_id);
                            stack.push(NfaThread {
                                state: *b,
                                slot_id: b_slot,
                            });
                            cur.state = *a;
                            stack.push(cur);
                        }
                        (false, true) => {
                            cur.state = *a;
                            stack.push(cur);
                        }
                        (true, false) => {
                            cur.state = *b;
                            stack.push(cur);
                        }
                        (true, true) => {
                            pool.free_slot(cur.slot_id);
                        }
                    }
                }
                Some(NfaState::Jump(t)) => {
                    cur.state = *t;
                    stack.push(cur);
                }
                Some(NfaState::Save(slot, t)) => {
                    pool.set(cur.slot_id, usize::from(*slot), pos);
                    cur.state = *t;
                    stack.push(cur);
                }
                Some(NfaState::Anchor(kind, t)) => {
                    if anchor_holds(*kind, pos, bytes) {
                        cur.state = *t;
                        stack.push(cur);
                    } else {
                        pool.free_slot(cur.slot_id);
                    }
                }
                Some(NfaState::Char(_, _)) => {
                    if !failed.is_dead(pos, cur.state) {
                        list.push(cur);
                    } else {
                        pool.free_slot(cur.slot_id);
                    }
                }
                Some(NfaState::Match) => {
                    list.push(cur);
                }
                None => {
                    pool.free_slot(cur.slot_id);
                }
            }
        }
        Ok(())
    }

    fn bump_gen(&self, scratch: &mut NfaScratchInner) {
        scratch.epoch = scratch.epoch.wrapping_add(1);
        if scratch.epoch == 0 {
            scratch.marks.fill(0);
            scratch.epoch = 1;
        }
    }

    fn has_match(&self, active: &[u32]) -> bool {
        for &sid in active {
            if matches!(self.states.get(sid as usize), Some(NfaState::Match)) {
                return true;
            }
        }
        false
    }

    fn add_epsilon(
        &self,
        scratch: &mut NfaScratchInner,
        start: u32,
        pos: usize,
        bytes: &[u8],
        into_curr: bool,
    ) {
        self.bump_gen(scratch);
        let epoch = scratch.epoch;
        scratch.stack.clear();
        scratch.stack.push(start);
        while let Some(sid) = scratch.stack.pop() {
            let idx = sid as usize;
            let Some(mark) = scratch.marks.get_mut(idx) else {
                continue;
            };
            if *mark == epoch {
                continue;
            }
            *mark = epoch;
            match self.states.get(idx) {
                Some(NfaState::Split(a, b)) => {
                    scratch.stack.push(*b);
                    scratch.stack.push(*a);
                }
                Some(NfaState::Jump(t) | NfaState::Save(_, t)) => {
                    scratch.stack.push(*t);
                }
                Some(NfaState::Anchor(kind, t)) => {
                    if anchor_holds(*kind, pos, bytes) {
                        scratch.stack.push(*t);
                    }
                }
                Some(NfaState::Char(_, _) | NfaState::Match) => {
                    if into_curr {
                        scratch.curr.push(sid);
                    } else {
                        scratch.next.push(sid);
                    }
                }
                None => {}
            }
        }
    }

    fn add_epsilon_into_next(
        &self,
        scratch: &mut NfaScratchInner,
        start: u32,
        pos: usize,
        bytes: &[u8],
    ) {
        let epoch = scratch.epoch;
        scratch.stack.clear();
        scratch.stack.push(start);
        while let Some(sid) = scratch.stack.pop() {
            let idx = sid as usize;
            let Some(mark) = scratch.marks.get_mut(idx) else {
                continue;
            };
            if *mark == epoch {
                continue;
            }
            *mark = epoch;
            match self.states.get(idx) {
                Some(NfaState::Split(a, b)) => {
                    scratch.stack.push(*b);
                    scratch.stack.push(*a);
                }
                Some(NfaState::Jump(t) | NfaState::Save(_, t)) => {
                    scratch.stack.push(*t);
                }
                Some(NfaState::Anchor(kind, t)) => {
                    if anchor_holds(*kind, pos, bytes) {
                        scratch.stack.push(*t);
                    }
                }
                Some(NfaState::Char(_, _) | NfaState::Match) => {
                    scratch.next.push(sid);
                }
                None => {}
            }
        }
    }
}

#[derive(Copy, Clone)]
struct NfaThread {
    state: u32,
    slot_id: u32,
}

/// Flat reusable slab of PikeVM capture slot arrays (`stride = (capture_groups + 1) * 2`).
#[derive(Default)]
struct SlotPool {
    slots: Vec<Option<usize>>,
    free: Vec<u32>,
    stride: usize,
}

impl SlotPool {
    fn reset(&mut self, stride: usize) {
        self.stride = stride.max(1);
        self.slots.clear();
        self.free.clear();
    }

    fn reset_if_large(&mut self) {
        self.slots.clear();
        self.free.clear();
        if self
            .slots
            .capacity()
            .saturating_mul(core::mem::size_of::<Option<usize>>())
            > MAX_SCRATCH_BYTES
        {
            self.slots = Vec::new();
        }
        if self
            .free
            .capacity()
            .saturating_mul(core::mem::size_of::<u32>())
            > MAX_SCRATCH_BYTES
        {
            self.free = Vec::new();
        }
    }

    fn alloc_start(&mut self, start_pos: usize) -> u32 {
        let stride = self.stride;
        if let Some(id) = self.free.pop() {
            let base = (id as usize).saturating_mul(stride);
            if let Some(slice) = self.slots.get_mut(base..base.saturating_add(stride)) {
                slice.fill(None);
                if let Some(s0) = slice.first_mut() {
                    *s0 = Some(start_pos);
                }
            }
            return id;
        }
        let base = self.slots.len();
        let id = u32::try_from(base / stride).unwrap_or(u32::MAX);
        self.slots.resize(base.saturating_add(stride), None);
        if let Some(s0) = self.slots.get_mut(base) {
            *s0 = Some(start_pos);
        }
        id
    }

    fn clone_slot(&mut self, src_id: u32) -> u32 {
        let stride = self.stride;
        let src_base = (src_id as usize).saturating_mul(stride);
        let src_end = src_base.saturating_add(stride);
        let (dst_id, dst_base) = if let Some(id) = self.free.pop() {
            (id, (id as usize).saturating_mul(stride))
        } else {
            let base = self.slots.len();
            let id = u32::try_from(base / stride).unwrap_or(u32::MAX);
            self.slots.resize(base.saturating_add(stride), None);
            (id, base)
        };
        let dst_end = dst_base.saturating_add(stride);
        if src_end <= self.slots.len() && dst_end <= self.slots.len() {
            self.slots.copy_within(src_base..src_end, dst_base);
        }
        dst_id
    }

    #[inline]
    fn free_slot(&mut self, id: u32) {
        self.free.push(id);
    }

    #[inline]
    fn set(&mut self, id: u32, slot_idx: usize, val: usize) {
        if slot_idx < self.stride {
            let idx = (id as usize)
                .saturating_mul(self.stride)
                .saturating_add(slot_idx);
            if let Some(s) = self.slots.get_mut(idx) {
                *s = Some(val);
            }
        }
    }

    #[inline]
    fn slice(&self, id: u32) -> &[Option<usize>] {
        let base = (id as usize).saturating_mul(self.stride);
        self.slots
            .get(base..base.saturating_add(self.stride))
            .unwrap_or(&[])
    }
}

fn slots_to_capture_groups(slots: &[Option<usize>]) -> CaptureGroups {
    let pairs = slots.len() / 2;
    let mut out = Vec::with_capacity(pairs);
    for g in 0..pairs {
        let s = slots.get(g * 2).copied().flatten();
        let e = slots.get(g * 2 + 1).copied().flatten();
        out.push(s.zip(e));
    }
    out
}

#[derive(Default)]
struct CaptureVm {
    visited: Vec<u32>,
    epoch: u32,
    curr: Vec<NfaThread>,
    next: Vec<NfaThread>,
    eps_stack: Vec<NfaThread>,
    lookahead_log: Vec<(usize, u32)>,
    pool: SlotPool,
}

impl CaptureVm {
    fn prepare(&mut self, n_states: usize, n_slots: usize) {
        if self.visited.len() < n_states {
            self.visited.resize(n_states, 0);
        }
        self.curr.clear();
        self.next.clear();
        self.eps_stack.clear();
        self.lookahead_log.clear();
        self.pool.reset(n_slots);
    }

    fn reset_if_large(&mut self) {
        self.curr.clear();
        self.next.clear();
        self.eps_stack.clear();
        self.lookahead_log.clear();
        if self
            .visited
            .capacity()
            .saturating_mul(core::mem::size_of::<u32>())
            > MAX_SCRATCH_BYTES
        {
            self.visited = Vec::new();
            self.epoch = 0;
        }
        if self
            .curr
            .capacity()
            .saturating_mul(core::mem::size_of::<NfaThread>())
            > MAX_SCRATCH_BYTES
        {
            self.curr = Vec::new();
        }
        if self
            .next
            .capacity()
            .saturating_mul(core::mem::size_of::<NfaThread>())
            > MAX_SCRATCH_BYTES
        {
            self.next = Vec::new();
        }
        if self
            .eps_stack
            .capacity()
            .saturating_mul(core::mem::size_of::<NfaThread>())
            > MAX_SCRATCH_BYTES
        {
            self.eps_stack = Vec::new();
        }
        if self
            .lookahead_log
            .capacity()
            .saturating_mul(core::mem::size_of::<(usize, u32)>())
            > MAX_SCRATCH_BYTES
        {
            self.lookahead_log = Vec::new();
        }
        self.pool.reset_if_large();
    }

    fn next_epoch(&mut self) -> u32 {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited.fill(0);
            self.epoch = 1;
        }
        self.epoch
    }
}

struct DeadFnvHasher(u64);

impl Default for DeadFnvHasher {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for DeadFnvHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// Memoizes `(byte_pos, state_id)` pairs proven unable to reach `NfaState::Match`,
/// guaranteeing `O(n · states)` total work across all matches in `find_all_captures`.
enum FailedStates {
    Empty,
    Bitset { words: Vec<u64>, n_states: usize },
    Sparse(HashSet<u64, BuildHasherDefault<DeadFnvHasher>>),
}

impl FailedStates {
    #[inline]
    fn pack_key(pos: usize, state: u32) -> u64 {
        ((pos as u64) << 16) | u64::from(state)
    }

    #[inline]
    fn is_dead(&self, pos: usize, state: u32) -> bool {
        match self {
            Self::Empty => false,
            Self::Bitset { words, n_states } => {
                let bit = pos.saturating_mul(*n_states).saturating_add(state as usize);
                let word_idx = bit / 64;
                let mask = 1u64 << (bit % 64);
                words.get(word_idx).is_some_and(|w| (w & mask) != 0)
            }
            Self::Sparse(set) => set.contains(&Self::pack_key(pos, state)),
        }
    }

    fn mark_all(&mut self, pairs: &[(usize, u32)], text_len: usize, n_states: usize) {
        if pairs.is_empty() || n_states == 0 {
            return;
        }
        if matches!(self, Self::Empty) {
            let total_bits = text_len.saturating_add(1).saturating_mul(n_states);
            if total_bits <= MAX_DEAD_BITSET_BITS {
                let word_count = total_bits.div_ceil(64);
                *self = Self::Bitset {
                    words: vec![0u64; word_count],
                    n_states,
                };
            } else {
                *self = Self::Sparse(HashSet::with_hasher(BuildHasherDefault::default()));
            }
        }
        match self {
            Self::Empty => {}
            Self::Bitset {
                words,
                n_states: ns,
            } => {
                for &(pos, state) in pairs {
                    let bit = pos.saturating_mul(*ns).saturating_add(state as usize);
                    if let Some(word) = words.get_mut(bit / 64) {
                        *word |= 1u64 << (bit % 64);
                    }
                }
            }
            Self::Sparse(set) => {
                for &(pos, state) in pairs {
                    set.insert(Self::pack_key(pos, state));
                }
            }
        }
    }
}

#[inline]
const fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn anchor_holds(kind: AnchorKind, pos: usize, bytes: &[u8]) -> bool {
    match kind {
        AnchorKind::StartText => pos == 0,
        AnchorKind::EndText => pos == bytes.len(),
        AnchorKind::StartLine => {
            pos == 0 || pos.checked_sub(1).and_then(|i| bytes.get(i)) == Some(&b'\n')
        }
        AnchorKind::EndLine => pos == bytes.len() || bytes.get(pos) == Some(&b'\n'),
        AnchorKind::WordBoundary => {
            let prev = pos
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_some_and(|&b| is_ascii_word_byte(b));
            let curr = bytes.get(pos).is_some_and(|&b| is_ascii_word_byte(b));
            prev != curr
        }
        AnchorKind::NotWordBoundary => {
            let prev = pos
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_some_and(|&b| is_ascii_word_byte(b));
            let curr = bytes.get(pos).is_some_and(|&b| is_ascii_word_byte(b));
            prev == curr
        }
    }
}

// ---------- Regex AST & Parser ----------

#[derive(Clone, Debug)]
struct AstNode {
    ast: RegexAst,
    /// Precomputed at AST construction time (`O(1)` lookup during NFA compilation, zero re-traversal).
    empty_no_effect: bool,
}

#[derive(Clone, Debug)]
enum RegexAst {
    Empty,
    Char(AstCharMatcher),
    Anchor(AnchorKind),
    Concat(Vec<AstNode>),
    Alt(Vec<AstNode>),
    Repeat {
        inner: Box<AstNode>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
    Capture {
        group: u16,
        inner: Box<AstNode>,
    },
}

impl AstNode {
    const fn empty() -> Self {
        Self {
            ast: RegexAst::Empty,
            empty_no_effect: true,
        }
    }

    const fn char_node(m: AstCharMatcher) -> Self {
        Self {
            ast: RegexAst::Char(m),
            empty_no_effect: false,
        }
    }

    const fn anchor(kind: AnchorKind) -> Self {
        Self {
            ast: RegexAst::Anchor(kind),
            empty_no_effect: false,
        }
    }

    fn concat(items: Vec<Self>) -> Self {
        let empty_no_effect = items.iter().all(|n| n.empty_no_effect);
        Self {
            ast: RegexAst::Concat(items),
            empty_no_effect,
        }
    }

    fn alt(branches: Vec<Self>) -> Self {
        let empty_no_effect = branches.iter().all(|n| n.empty_no_effect);
        Self {
            ast: RegexAst::Alt(branches),
            empty_no_effect,
        }
    }

    fn repeat(inner: Self, min: usize, max: Option<usize>, lazy: bool) -> Self {
        let empty_no_effect = max == Some(0) || inner.empty_no_effect;
        Self {
            ast: RegexAst::Repeat {
                inner: Box::new(inner),
                min,
                max,
                lazy,
            },
            empty_no_effect,
        }
    }

    fn capture(group: u16, inner: Self) -> Self {
        Self {
            ast: RegexAst::Capture {
                group,
                inner: Box::new(inner),
            },
            empty_no_effect: false,
        }
    }

    fn is_start_anchored(&self) -> bool {
        match &self.ast {
            RegexAst::Anchor(AnchorKind::StartText) => true,
            RegexAst::Concat(items) => items.first().is_some_and(Self::is_start_anchored),
            RegexAst::Alt(alts) => !alts.is_empty() && alts.iter().all(Self::is_start_anchored),
            RegexAst::Capture { inner, .. } => inner.is_start_anchored(),
            _ => false,
        }
    }

    /// Returns `true` if this AST node matches only the empty string with no side effects
    /// (no anchors, no capture saves, no character transitions) in `O(1)` time.
    #[inline]
    const fn is_empty_no_effect(&self) -> bool {
        self.empty_no_effect
    }
}

/// Assigns sequential 1-based capture group indices only to live subtrees (skipping dead
/// `{0}` repetitions) and enforces [`MAX_CAPTURE_GROUPS`].
fn assign_capture_groups(node: &mut AstNode, group_count: &mut u16) -> Result<(), CelError> {
    match &mut node.ast {
        RegexAst::Empty | RegexAst::Char(_) | RegexAst::Anchor(_) => Ok(()),
        RegexAst::Concat(items) | RegexAst::Alt(items) => {
            for item in items {
                assign_capture_groups(item, group_count)?;
            }
            Ok(())
        }
        RegexAst::Repeat { inner, max, .. } => {
            if *max == Some(0) {
                return Ok(());
            }
            assign_capture_groups(inner, group_count)
        }
        RegexAst::Capture { group, inner } => {
            if *group_count >= MAX_CAPTURE_GROUPS {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "regular expression exceeds maximum capture group limit",
                ));
            }
            *group_count = group_count.saturating_add(1);
            *group = *group_count;
            assign_capture_groups(inner, group_count)
        }
    }
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
    flags: u8,
    depth: usize,
}

impl<'a> RegexParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek2(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_alt(&mut self) -> Result<AstNode, CelError> {
        let mut branches = Vec::new();
        branches.push(self.parse_concat()?);
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or_else(AstNode::empty))
        } else {
            Ok(AstNode::alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<AstNode, CelError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        match items.len() {
            0 => Ok(AstNode::empty()),
            1 => Ok(items.pop().unwrap_or_else(AstNode::empty)),
            _ => Ok(AstNode::concat(items)),
        }
    }

    fn parse_atom(&mut self) -> Result<AstNode, CelError> {
        let Some(ch) = self.next_char() else {
            return Ok(AstNode::empty());
        };
        match ch {
            '.' => {
                if (self.flags & FLAG_DOT_MATCHES_NL) != 0 {
                    Ok(AstNode::char_node(AstCharMatcher::Any))
                } else {
                    Ok(AstNode::char_node(AstCharMatcher::AnyExceptNl))
                }
            }
            '^' => {
                if (self.flags & FLAG_MULTILINE) != 0 {
                    Ok(AstNode::anchor(AnchorKind::StartLine))
                } else {
                    Ok(AstNode::anchor(AnchorKind::StartText))
                }
            }
            '$' => {
                if (self.flags & FLAG_MULTILINE) != 0 {
                    Ok(AstNode::anchor(AnchorKind::EndLine))
                } else {
                    Ok(AstNode::anchor(AnchorKind::EndText))
                }
            }
            '(' => self.parse_group(),
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' => Err(err_cold(
                CelErrorKind::InvalidArgument,
                "quantifier with no preceding atom in regular expression",
            )),
            other => Ok(self.literal_node(other)),
        }
    }

    fn literal_node(&self, c: char) -> AstNode {
        if (self.flags & FLAG_CASE_INSENSITIVE) != 0 {
            AstNode::char_node(AstCharMatcher::LiteralFold(c))
        } else {
            AstNode::char_node(AstCharMatcher::Literal(c))
        }
    }

    fn parse_group(&mut self) -> Result<AstNode, CelError> {
        self.depth += 1;
        if self.depth > MAX_GROUP_DEPTH {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "regular expression group nesting too deep",
            ));
        }
        let saved_flags = self.flags;
        let res = if self.peek() == Some('?') {
            self.pos += 1;
            self.parse_special_group(saved_flags)
        } else {
            let inner = self.parse_alt()?;
            if self.next_char() != Some(')') {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "unclosed group '(' in regular expression",
                ));
            }
            self.flags = saved_flags;
            Ok(AstNode::capture(0, inner))
        };
        self.depth -= 1;
        res
    }

    fn parse_special_group(&mut self, saved_flags: u8) -> Result<AstNode, CelError> {
        let mut neg = false;
        let mut new_flags = self.flags;
        let is_non_capturing = loop {
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                    break true;
                }
                Some(')') => {
                    self.pos += 1;
                    break false;
                }
                Some('-') => {
                    self.pos += 1;
                    neg = true;
                }
                Some('i') => {
                    self.pos += 1;
                    apply_flag(&mut new_flags, FLAG_CASE_INSENSITIVE, neg);
                }
                Some('s') => {
                    self.pos += 1;
                    apply_flag(&mut new_flags, FLAG_DOT_MATCHES_NL, neg);
                }
                Some('m') => {
                    self.pos += 1;
                    apply_flag(&mut new_flags, FLAG_MULTILINE, neg);
                }
                _ => {
                    return Err(err_cold(
                        CelErrorKind::InvalidArgument,
                        "unsupported inline group syntax in regular expression",
                    ));
                }
            }
        };
        self.flags = new_flags;
        if is_non_capturing {
            let inner = self.parse_alt()?;
            if self.next_char() != Some(')') {
                return Err(err_cold(
                    CelErrorKind::InvalidArgument,
                    "unclosed non-capturing group in regular expression",
                ));
            }
            self.flags = saved_flags;
            Ok(inner)
        } else {
            Ok(AstNode::empty())
        }
    }

    fn parse_quantifier(&mut self, atom: AstNode) -> Result<AstNode, CelError> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') => {
                let save = self.pos;
                if let Some(bounds) = self.try_parse_brace_quantifier()? {
                    bounds
                } else {
                    self.pos = save;
                    return Ok(atom);
                }
            }
            _ => return Ok(atom),
        };
        let lazy = if self.peek() == Some('?') {
            self.pos += 1;
            true
        } else {
            false
        };
        if max == Some(0) {
            return Ok(AstNode::empty());
        }
        Ok(AstNode::repeat(atom, min, max, lazy))
    }

    fn try_parse_brace_quantifier(&mut self) -> Result<Option<(usize, Option<usize>)>, CelError> {
        self.pos += 1; // consume '{'
        let Some(min) = self.read_usize() else {
            return Ok(None);
        };
        let max = match self.peek() {
            Some('}') => {
                self.pos += 1;
                Some(min)
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    None
                } else {
                    let Some(m) = self.read_usize() else {
                        return Ok(None);
                    };
                    if self.next_char() != Some('}') {
                        return Ok(None);
                    }
                    if m < min {
                        return Err(err_cold(
                            CelErrorKind::InvalidArgument,
                            "invalid repetition range {min,max} with max < min",
                        ));
                    }
                    Some(m)
                }
            }
            _ => return Ok(None),
        };
        if min > MAX_REPEAT_COUNT || max.is_some_and(|m| m > MAX_REPEAT_COUNT) {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "repetition count exceeds regex safety bound",
            ));
        }
        Ok(Some((min, max)))
    }

    fn read_usize(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val = 0usize;
        while let Some(c) = self.peek() {
            if let Some(d) = c.to_digit(10) {
                val = val.saturating_mul(10).saturating_add(d as usize);
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start { None } else { Some(val) }
    }

    fn parse_escape(&mut self) -> Result<AstNode, CelError> {
        let Some(ch) = self.next_char() else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "trailing backslash in regular expression",
            ));
        };
        match ch {
            'd' => Ok(class_ast(false, digit_ranges(), false)),
            'D' => Ok(class_ast(true, digit_ranges(), false)),
            'w' => Ok(class_ast(false, word_ranges(), false)),
            'W' => Ok(class_ast(true, word_ranges(), false)),
            's' => Ok(class_ast(false, space_ranges(), false)),
            'S' => Ok(class_ast(true, space_ranges(), false)),
            'A' => Ok(AstNode::anchor(AnchorKind::StartText)),
            'z' => Ok(AstNode::anchor(AnchorKind::EndText)),
            'b' => Ok(AstNode::anchor(AnchorKind::WordBoundary)),
            'B' => Ok(AstNode::anchor(AnchorKind::NotWordBoundary)),
            'a' => Ok(self.literal_node('\x07')),
            'n' => Ok(self.literal_node('\n')),
            'r' => Ok(self.literal_node('\r')),
            't' => Ok(self.literal_node('\t')),
            'f' => Ok(self.literal_node('\x0C')),
            'v' => Ok(self.literal_node('\x0B')),
            'x' => {
                let code = self.read_hex_byte()?;
                Ok(self.literal_node(char::from(code)))
            }
            c if c.is_ascii_punctuation() => Ok(self.literal_node(c)),
            other => {
                let mut buf = [0u8; 8];
                let esc = other.encode_utf8(&mut buf);
                Err(err_msg1(
                    CelErrorKind::InvalidArgument,
                    "unsupported regular expression escape sequence",
                    esc,
                ))
            }
        }
    }

    fn read_hex_byte(&mut self) -> Result<u8, CelError> {
        let hi = self
            .next_char()
            .and_then(|c| c.to_digit(16))
            .ok_or_else(|| err_cold(CelErrorKind::InvalidArgument, "invalid \\x hex escape"))?;
        let lo = self
            .next_char()
            .and_then(|c| c.to_digit(16))
            .ok_or_else(|| err_cold(CelErrorKind::InvalidArgument, "invalid \\x hex escape"))?;
        let byte = u8::try_from(hi * 16 + lo).unwrap_or(0);
        Ok(byte)
    }

    fn parse_char_class(&mut self) -> Result<AstNode, CelError> {
        let case_insensitive = (self.flags & FLAG_CASE_INSENSITIVE) != 0;
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut first = true;
        while let Some(ch) = self.next_char() {
            if ch == ']' && !first {
                return Ok(AstNode::char_node(AstCharMatcher::Class {
                    negated,
                    ranges,
                    case_insensitive,
                }));
            }
            first = false;
            if ch == '\\' {
                self.parse_class_escape(&mut ranges)?;
                continue;
            }
            if self.peek() == Some('-') && self.peek2() != Some(']') {
                self.pos += 1; // consume '-'
                let end = match self.next_char() {
                    Some('\\') => self.read_single_class_escape()?,
                    Some(c) => c,
                    None => {
                        return Err(err_cold(
                            CelErrorKind::InvalidArgument,
                            "unclosed character class in regular expression",
                        ));
                    }
                };
                if end < ch {
                    return Err(err_cold(
                        CelErrorKind::InvalidArgument,
                        "descending character range in regular expression",
                    ));
                }
                ranges.push((ch, end));
            } else {
                ranges.push((ch, ch));
            }
        }
        Err(err_cold(
            CelErrorKind::InvalidArgument,
            "unclosed '[' character class in regular expression",
        ))
    }

    fn parse_class_escape(&mut self, ranges: &mut Vec<(char, char)>) -> Result<(), CelError> {
        let Some(ch) = self.next_char() else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "trailing backslash inside character class",
            ));
        };
        match ch {
            'd' => ranges.extend_from_slice(&digit_ranges()),
            'w' => ranges.extend_from_slice(&word_ranges()),
            's' => ranges.extend_from_slice(&space_ranges()),
            'a' => ranges.push(('\x07', '\x07')),
            'n' => ranges.push(('\n', '\n')),
            'r' => ranges.push(('\r', '\r')),
            't' => ranges.push(('\t', '\t')),
            'f' => ranges.push(('\x0C', '\x0C')),
            'v' => ranges.push(('\x0B', '\x0B')),
            'x' => {
                let c = char::from(self.read_hex_byte()?);
                ranges.push((c, c));
            }
            c if c.is_ascii_punctuation() => ranges.push((c, c)),
            other => {
                let mut buf = [0u8; 8];
                let esc = other.encode_utf8(&mut buf);
                return Err(err_msg1(
                    CelErrorKind::InvalidArgument,
                    "unsupported escape sequence inside character class",
                    esc,
                ));
            }
        }
        Ok(())
    }

    fn read_single_class_escape(&mut self) -> Result<char, CelError> {
        let Some(ch) = self.next_char() else {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "trailing backslash in character class range",
            ));
        };
        match ch {
            'a' => Ok('\x07'),
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'f' => Ok('\x0C'),
            'v' => Ok('\x0B'),
            'x' => Ok(char::from(self.read_hex_byte()?)),
            c if c.is_ascii_punctuation() => Ok(c),
            other => {
                let mut buf = [0u8; 8];
                let esc = other.encode_utf8(&mut buf);
                Err(err_msg1(
                    CelErrorKind::InvalidArgument,
                    "unsupported escape sequence in character class range",
                    esc,
                ))
            }
        }
    }
}

const fn apply_flag(flags: &mut u8, bit: u8, neg: bool) {
    if neg {
        *flags &= !bit;
    } else {
        *flags |= bit;
    }
}

fn digit_ranges() -> Vec<(char, char)> {
    vec![('0', '9')]
}

fn word_ranges() -> Vec<(char, char)> {
    vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')]
}

fn space_ranges() -> Vec<(char, char)> {
    vec![('\t', '\r'), (' ', ' ')]
}

fn class_ast(negated: bool, ranges: Vec<(char, char)>, case_insensitive: bool) -> AstNode {
    AstNode::char_node(AstCharMatcher::Class {
        negated,
        ranges,
        case_insensitive,
    })
}

// ---------- NFA Compiler ----------

struct NfaCompiler {
    states: Vec<NfaState>,
    class_ranges: Vec<(char, char)>,
    work_steps: usize,
}

impl NfaCompiler {
    fn compile_matcher(&mut self, m: &AstCharMatcher) -> Result<CharMatcher, CelError> {
        match m {
            AstCharMatcher::Literal(c) => Ok(CharMatcher::Literal(*c)),
            AstCharMatcher::LiteralFold(c) => Ok(CharMatcher::LiteralFold(*c)),
            AstCharMatcher::AnyExceptNl => Ok(CharMatcher::AnyExceptNl),
            AstCharMatcher::Any => Ok(CharMatcher::Any),
            AstCharMatcher::Class {
                negated,
                ranges,
                case_insensitive,
            } => {
                let len = u16::try_from(ranges.len()).map_err(|_err| {
                    err_cold(CelErrorKind::InvalidArgument, "regex class range overflow")
                })?;
                let start = if !ranges.is_empty() && self.class_ranges.ends_with(ranges) {
                    u32::try_from(self.class_ranges.len().saturating_sub(ranges.len())).map_err(
                        |_err| {
                            err_cold(CelErrorKind::InvalidArgument, "regex class range overflow")
                        },
                    )?
                } else {
                    let s = u32::try_from(self.class_ranges.len()).map_err(|_err| {
                        err_cold(CelErrorKind::InvalidArgument, "regex class range overflow")
                    })?;
                    self.class_ranges.extend_from_slice(ranges);
                    s
                };
                Ok(CharMatcher::Class {
                    start,
                    len,
                    negated: *negated,
                    case_insensitive: *case_insensitive,
                })
            }
        }
    }
    fn tick_work(&mut self) -> Result<(), CelError> {
        self.work_steps = self.work_steps.saturating_add(1);
        if self.work_steps > MAX_COMPILE_WORK {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "regular expression too complex",
                "compilation work limit exceeded",
            ));
        }
        Ok(())
    }

    fn push(&mut self, state: NfaState) -> Result<u32, CelError> {
        if self.states.len() >= MAX_REGEX_STATES {
            return Err(err_msg1(
                CelErrorKind::InvalidArgument,
                "regular expression too complex",
                "state limit exceeded",
            ));
        }
        let id = u32::try_from(self.states.len())
            .map_err(|_err| err_cold(CelErrorKind::InvalidArgument, "regex state overflow"))?;
        self.states.push(state);
        Ok(id)
    }

    fn compile_node(&mut self, node: &AstNode, next: u32) -> Result<u32, CelError> {
        self.tick_work()?;
        match &node.ast {
            RegexAst::Empty => Ok(next),
            RegexAst::Char(m) => {
                let matcher = self.compile_matcher(m)?;
                self.push(NfaState::Char(matcher, next))
            }
            RegexAst::Anchor(a) => self.push(NfaState::Anchor(*a, next)),
            RegexAst::Concat(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile_node(item, cur)?;
                }
                Ok(cur)
            }
            RegexAst::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let Some(last) = iter.next() else {
                    return Ok(next);
                };
                let mut cur = self.compile_node(last, next)?;
                for br in iter {
                    let lhs = self.compile_node(br, next)?;
                    cur = self.push(NfaState::Split(lhs, cur))?;
                }
                Ok(cur)
            }
            RegexAst::Capture { group, inner } => {
                let close_slot = group.saturating_mul(2).saturating_add(1);
                let open_slot = group.saturating_mul(2);
                let close_id = self.push(NfaState::Save(close_slot, next))?;
                let inner_id = self.compile_node(inner, close_id)?;
                self.push(NfaState::Save(open_slot, inner_id))
            }
            RegexAst::Repeat {
                inner,
                min,
                max,
                lazy,
            } => self.compile_repeat(inner, *min, *max, *lazy, next),
        }
    }

    fn compile_repeat(
        &mut self,
        inner: &AstNode,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        next: u32,
    ) -> Result<u32, CelError> {
        self.tick_work()?;
        // Short-circuit empty/no-effect operands (e.g. `((?:){100}){100}`) in O(1) work
        // using the precomputed `empty_no_effect` flag on `AstNode` (zero AST re-traversal).
        if inner.is_empty_no_effect() {
            return Ok(next);
        }
        let mut tail = match max {
            None => {
                // Zero or more of `inner` after the `min` mandatory copies.
                let split_id = self.push(NfaState::Jump(next))?;
                let body = self.compile_node(inner, split_id)?;
                if let Some(slot) = self.states.get_mut(split_id as usize) {
                    *slot = if lazy {
                        NfaState::Split(next, body)
                    } else {
                        NfaState::Split(body, next)
                    };
                }
                split_id
            }
            Some(hi) => {
                let opt_count = hi.saturating_sub(min);
                let mut cur = next;
                for _ in 0..opt_count {
                    self.tick_work()?;
                    let body = self.compile_node(inner, cur)?;
                    cur = if lazy {
                        self.push(NfaState::Split(cur, body))?
                    } else {
                        self.push(NfaState::Split(body, cur))?
                    };
                }
                cur
            }
        };
        for _ in 0..min {
            self.tick_work()?;
            tail = self.compile_node(inner, tail)?;
        }
        Ok(tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_all_captures_is_linear_on_lookahead_to_eof_patterns() {
        let text = "a".repeat(2000);

        // Higher-priority lookahead-to-EOF branch before short match: `(a.*b|a)`.
        let re_hi = NfaRegex::compile("(a.*b|a)").expect("compile");
        let mut cost = CostTracker::new(100_000);
        let (caps_metered, steps_hi) = re_hi
            .find_all_captures_with_steps(&text, usize::MAX, Some(&mut cost))
            .expect("linear metered search");
        assert_eq!(caps_metered.len(), 2000);
        // Strictly linear: first call scans 2000 chars, remaining 1999 matches prune in O(1) each (~4000 steps << 2,000,000).
        assert!(
            steps_hi <= 6000,
            "expected linear steps for (a.*b|a), got {steps_hi}"
        );
        // Public `find_all_captures` must also return all 2000 matches in linear time.
        let caps_pub = re_hi.find_all_captures(&text, usize::MAX);
        assert_eq!(caps_pub.len(), 2000);

        // Short match before lookahead branch: `(a|a.*b)`.
        let re_lo = NfaRegex::compile("(a|a.*b)").expect("compile");
        let mut cost_lo = CostTracker::new(100_000);
        let (caps_lo, steps_lo) = re_lo
            .find_all_captures_with_steps(&text, usize::MAX, Some(&mut cost_lo))
            .expect("linear metered search");
        assert_eq!(caps_lo.len(), 2000);
        assert!(
            steps_lo <= 6000,
            "expected linear steps for (a|a.*b), got {steps_lo}"
        );
        assert_eq!(re_lo.find_all_captures(&text, usize::MAX).len(), 2000);

        // Verify exact semantics when the lookahead DOES match mid-string.
        let mixed = format!("{}b{}", "a".repeat(100), "a".repeat(100));
        let (caps_mixed, steps_mixed) = re_hi
            .find_all_captures_with_steps(&mixed, usize::MAX, None)
            .expect("mixed search");
        assert_eq!(caps_mixed.len(), 101);
        assert_eq!(
            caps_mixed
                .first()
                .and_then(|c| c.first())
                .copied()
                .flatten(),
            Some((0, 101))
        );
        assert_eq!(
            caps_mixed.get(1).and_then(|c| c.first()).copied().flatten(),
            Some((101, 102))
        );
        assert!(
            steps_mixed <= 600,
            "expected linear steps on mixed input, got {steps_mixed}"
        );

        // Empty-match lookahead pattern `(a*b|)` must also stay linear.
        let short_text = "a".repeat(400);
        let re_empty = NfaRegex::compile("(a*b|)").expect("compile");
        let (caps_empty, steps_empty) = re_empty
            .find_all_captures_with_steps(&short_text, usize::MAX, None)
            .expect("empty lookahead");
        assert_eq!(caps_empty.len(), 401);
        assert!(
            steps_empty <= 1200,
            "expected linear steps for (a*b|), got {steps_empty}"
        );
    }

    #[test]
    fn nested_repetition_compilation_is_strictly_bounded() {
        // Deeply nested empty-no-effect repetitions short-circuit in O(1) via precomputed bit.
        let mut empty_pat = "(?:)".to_owned();
        for _ in 0..30 {
            empty_pat = format!("(?:{empty_pat}){{1,500}}");
        }
        let re_empty =
            NfaRegex::compile(&empty_pat).expect("empty nested repeats compile in O(depth)");
        assert!(re_empty.is_match(""));

        // Deeply nested non-empty repetitions cleanly trip `MAX_COMPILE_WORK` / `MAX_REGEX_STATES`.
        let mut non_empty_pat = "a".to_owned();
        for _ in 0..24 {
            non_empty_pat = format!("(?:{non_empty_pat}){{1,2}}");
        }
        let err = NfaRegex::compile(&non_empty_pat).expect_err("deep non-empty repeats rejected");
        assert_eq!(err.kind(), CelErrorKind::InvalidArgument);
    }

    #[test]
    fn dead_zero_repeat_captures_ignored_and_slot_clones_metered() {
        // 1. 100 capture groups inside `{0}` allocate ZERO capture slots and compile cleanly.
        let dead_groups = format!("({}){{0}}(x)", "(a)".repeat(100));
        let re_dead = NfaRegex::compile(&dead_groups).expect("dead {0} groups ignored");
        assert_eq!(re_dead.capture_group_count(), 1);
        let caps = re_dead.find_captures("x").expect("matches x");
        assert_eq!(caps.len(), 2);
        assert_eq!(caps.first().copied().flatten(), Some((0, 1)));
        assert_eq!(caps.get(1).copied().flatten(), Some((0, 1)));

        // 2. More than MAX_CAPTURE_GROUPS live groups are rejected at compile time.
        let too_many_live = "(a)".repeat(usize::from(MAX_CAPTURE_GROUPS) + 1);
        let err = NfaRegex::compile(&too_many_live).expect_err("over MAX_CAPTURE_GROUPS rejected");
        assert_eq!(err.kind(), CelErrorKind::InvalidArgument);

        // 3. Active splits with many capture groups charge `slot_count` per slot clone,
        //    so cost scales with capture group count and trips a tight budget.
        let pat_few = "(?:a|b)+(?:a|b)+z";
        let pat_many = format!("{}z", "(a|b)".repeat(32));
        let re_few = NfaRegex::compile(pat_few).expect("compile few");
        let re_many = NfaRegex::compile(&pat_many).expect("compile many");
        assert_eq!(re_few.capture_group_count(), 0);
        assert_eq!(re_many.capture_group_count(), 32);

        let text = "a".repeat(40);
        let mut cost_few = CostTracker::new(100_000);
        let _ = re_few
            .find_captures_from_metered(&text, 0, Some(&mut cost_few))
            .expect("few ok");
        let mut cost_many = CostTracker::new(100_000);
        let _ = re_many
            .find_captures_from_metered(&text, 0, Some(&mut cost_many))
            .expect("many ok");
        assert!(
            cost_many.used() > cost_few.used() * 5,
            "expected slot-clone cost scaling: few={}, many={}",
            cost_few.used(),
            cost_many.used()
        );

        let mut tight = CostTracker::new(1_000);
        let budget_err = re_many
            .find_captures_from_metered(&text, 0, Some(&mut tight))
            .expect_err("tight budget trips on slot-clone work");
        assert_eq!(budget_err.kind(), CelErrorKind::CostBudgetExceeded);
    }

    #[test]
    fn pooled_capture_vm_reuses_slot_slab_across_calls_and_resets() {
        let re1 = NfaRegex::compile("([a-z]+)-([0-9]+)").expect("compile re1");
        let re2 = NfaRegex::compile("([a-z0-9]{1,8})").expect("compile re2");
        let mut scratch = NfaScratch::default();

        for _ in 0..8 {
            let caps = re1
                .find_captures_from_metered_with_scratch(
                    "prefix foo-42 suffix",
                    0,
                    None,
                    &mut scratch,
                )
                .expect("eval re1")
                .expect("match re1");
            assert_eq!(caps.first().copied().flatten(), Some((7, 13)));
            assert_eq!(caps.get(1).copied().flatten(), Some((7, 10)));
            assert_eq!(caps.get(2).copied().flatten(), Some((11, 13)));

            let all = re2
                .find_all_captures_metered_with_scratch("aa bb cc", usize::MAX, None, &mut scratch)
                .expect("eval re2");
            assert_eq!(all.len(), 3);
        }

        scratch.reset_if_large();
        let caps = re1
            .find_captures_from_metered_with_scratch("bar-99", 0, None, &mut scratch)
            .expect("eval after reset")
            .expect("match after reset");
        assert_eq!(caps.get(1).copied().flatten(), Some((0, 3)));
        assert_eq!(caps.get(2).copied().flatten(), Some((4, 6)));
    }
}
