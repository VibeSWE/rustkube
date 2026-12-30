use std::sync::Mutex;

use crate::{POOL_MAX, lock};

/// Keeps one warm LIFO connection and drops oversized (> 8 KiB) buffers on burst peers.
pub(crate) fn pool_return<T>(pool: &Mutex<Vec<T>>, mut item: T, release: fn(&mut T)) {
    let mut g = lock(pool);
    if g.is_empty() {
        g.push(item);
    } else if g.len() < POOL_MAX {
        release(&mut item);
        let top = g.len() - 1;
        g.push(item);
        g.swap(top, top + 1);
    }
}
