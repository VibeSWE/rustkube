//! Runs [`rustkube_server_podnet::iptables_hint`] next to a node's kubelet.

use rk_informer::ShutdownSignal;
pub use rustkube_server_podnet::iptables_hint::{HINT_CHAIN, remove};
use rustkube_server_podnet::iptables_hint::{Keeper, RECHECK};

/// Creates the chain now and re-checks it every [`RECHECK`] until `shutdown`,
/// off the async workers. Nothing waits for it: upstream's kubelet starts
/// pods regardless.
pub fn spawn(mut shutdown: ShutdownSignal) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut keeper = Keeper::default();
        let mut tick = tokio::time::interval(RECHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            let pass = tokio::task::spawn_blocking(move || {
                keeper.pass();
                keeper
            });
            keeper = tokio::select! {
                () = shutdown.cancelled() => return,
                done = pass => match done {
                    Ok(k) => k,
                    Err(_) => return,
                },
            };
        }
    })
}
