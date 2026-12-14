//! F-324 r8: deterministic points between a check and its use, for tests
//! only. [`point`] marks one (`"u2-between"`: between the two observations
//! of a runtime; `"u2-confirm"`: before preflight's last confirmation;
//! `"u5-plan-act"`: between an uninstall's plan and its actions). A test
//! installs a closure with [`set`] that changes the host there (starts a
//! runtime, changes its `MainPID`, mounts over a fixed root, swaps a
//! journal directory).
//!
//! Inert in production: without `cfg(test)` [`point`] is an empty function
//! (no state, no symbol beyond an empty inlined call) and [`set`] does not
//! exist, so a release binary cannot run a hook.

#[cfg(test)]
use std::cell::RefCell;

#[cfg(test)]
type Hook = Box<dyn FnMut(&str)>;

#[cfg(test)]
thread_local! {
    static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
}

/// Runs this thread's hook (tests) at point `name`.
#[cfg(test)]
pub(crate) fn point(name: &str) {
    let hook = HOOK.with(|h| h.borrow_mut().take());
    if let Some(mut f) = hook {
        f(name);
        HOOK.with(|h| {
            let mut slot = h.borrow_mut();
            if slot.is_none() {
                *slot = Some(f);
            }
        });
    }
}

/// Production: nothing.
#[cfg(not(test))]
#[inline]
pub(crate) fn point(_name: &str) {}

/// Clears this thread's hook when dropped.
#[cfg(test)]
pub(crate) struct Guard;

#[cfg(test)]
impl Drop for Guard {
    fn drop(&mut self) {
        HOOK.with(|h| *h.borrow_mut() = None);
    }
}

/// Installs `f` as this thread's hook until the returned guard drops.
#[cfg(test)]
#[must_use]
pub(crate) fn set(f: impl FnMut(&str) + 'static) -> Guard {
    HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    Guard
}
