//! macOS IOKit sleep / wake / power-off [`ShutdownSource`] for `rustkube-agent`.
//!
//! Uses Apple's `IORegisterForSystemPower` + `IOAllowPowerChange` on a
//! dedicated bounded-stack `CFRunLoop` thread so closing the MacBook lid or
//! putting macOS to sleep delays suspend (up to macOS's 30 s IOKit ceiling)
//! while `rk-kubelet` cordons the node and drains pods, releases the delay
//! immediately once drained, and automatically rejoins when macOS wakes
//! (`kIOMessageSystemHasPoweredOn`).
//!
//! All event classification and sleep-ack state transitions live in pure safe
//! Rust so they are unit-tested on every host OS; only the minimal macOS IOKit
//! / CoreFoundation FFI wrapper uses `unsafe`.

#![allow(unsafe_code)]
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::sync::{Arc, Mutex, PoisonError};

use rk_kubelet::node_shutdown::HostEvent;

/// `<IOKit/IOMessage.h>`: `iokit_common_msg(0x250)` — system powering off.
pub(crate) const K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF: u32 = 0xe000_0250;
/// `<IOKit/IOMessage.h>`: `iokit_common_msg(0x270)` — idle sleep query.
pub(crate) const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
/// `<IOKit/IOMessage.h>`: `iokit_common_msg(0x280)` — imminent sleep (lid close / manual / idle).
pub(crate) const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
/// `<IOKit/IOMessage.h>`: `iokit_common_msg(0x300)` — system woke and powered on.
pub(crate) const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

/// What the IOKit callback should do for a given power message type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PowerAction {
    /// Acknowledge immediately (`kIOMessageCanSystemSleep`); the real drain
    /// happens on the subsequent `kIOMessageSystemWillSleep`.
    AllowImmediately,
    /// Hold the `notification_id` in [`PendingAckSlot`] until `InhibitLock`
    /// releases, and emit `HostEvent` to the kubelet shutdown manager.
    HoldAndEmit(HostEvent),
    /// Emit `HostEvent` without holding a power-change ack.
    Emit(HostEvent),
    /// Unrelated power message.
    Ignore,
}

/// Classifies an IOKit `IOServiceInterestCallback` `message_type`.
#[must_use]
pub(crate) const fn classify_iokit_message(message_type: u32) -> PowerAction {
    match message_type {
        K_IO_MESSAGE_CAN_SYSTEM_SLEEP => PowerAction::AllowImmediately,
        K_IO_MESSAGE_SYSTEM_WILL_SLEEP => PowerAction::HoldAndEmit(HostEvent::Sleep(true)),
        K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => PowerAction::Emit(HostEvent::Sleep(false)),
        K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF => PowerAction::HoldAndEmit(HostEvent::Shutdown(true)),
        _ => PowerAction::Ignore,
    }
}

type AckFn = Arc<dyn Fn(u32, isize) + Send + Sync>;

struct AckState {
    root_port: u32,
    pending: Option<isize>,
    closed: bool,
}

/// Coordinates a single pending IOKit `IOAllowPowerChange` notification ID
/// between the `CFRunLoop` callback and [`rk_kubelet::node_shutdown::InhibitLock`].
pub(crate) struct PendingAckSlot {
    state: Mutex<AckState>,
    ack: AckFn,
}

impl PendingAckSlot {
    pub(crate) fn new(root_port: u32, ack: AckFn) -> Self {
        Self {
            state: Mutex::new(AckState {
                root_port,
                pending: None,
                closed: false,
            }),
            ack,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AckState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `notification_id` to be acknowledged when [`SleepAckToken`] is
    /// dropped. If the slot is already closed, acknowledges immediately. If an
    /// older unacknowledged ID was somehow present, acknowledges it first so
    /// macOS is never left hanging.
    pub(crate) fn store_pending(&self, notification_id: isize) {
        let (immediate, stale) = {
            let mut st = self.lock();
            if st.closed {
                (Some((st.root_port, notification_id)), None)
            } else {
                let prev = st
                    .pending
                    .replace(notification_id)
                    .map(|old| (st.root_port, old));
                (None, prev)
            }
        };
        if let Some((port, old)) = stale {
            (self.ack)(port, old);
        }
        if let Some((port, id)) = immediate {
            (self.ack)(port, id);
        }
    }

    /// Acknowledges any pending notification ID (idempotent).
    pub(crate) fn ack_pending(&self) {
        let to_ack = {
            let mut st = self.lock();
            st.pending.take().map(|id| (st.root_port, id))
        };
        if let Some((port, id)) = to_ack {
            (self.ack)(port, id);
        }
    }

    /// Marks the slot closed and acknowledges any pending notification ID.
    pub(crate) fn close(&self) {
        let to_ack = {
            let mut st = self.lock();
            st.closed = true;
            st.pending.take().map(|id| (st.root_port, id))
        };
        if let Some((port, id)) = to_ack {
            (self.ack)(port, id);
        }
    }
}

/// RAII token placed inside [`rk_kubelet::node_shutdown::InhibitLock`].
/// Dropping it releases macOS's sleep delay via `IOAllowPowerChange`.
pub(crate) struct SleepAckToken(pub(crate) Arc<PendingAckSlot>);

impl Drop for SleepAckToken {
    fn drop(&mut self) {
        self.0.ack_pending();
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use core::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use rk_kubelet::node_shutdown::{BoxFuture, HostEvent, InhibitLock, ShutdownSource};
    use tokio::sync::{mpsc, oneshot};

    use super::{PendingAckSlot, PowerAction, SleepAckToken, classify_iokit_message};

    type IoConnect = u32;
    type IoObject = u32;
    type IoService = u32;
    type KernReturn = i32;
    type IoNotificationPortRef = *mut c_void;
    type CfRunLoopRef = *mut c_void;
    type CfRunLoopSourceRef = *mut c_void;
    type CfStringRef = *const c_void;

    type IoServiceInterestCallback = extern "C" fn(
        refcon: *mut c_void,
        service: IoService,
        message_type: u32,
        message_argument: *mut c_void,
    );

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            refcon: *mut c_void,
            the_port_ref: *mut IoNotificationPortRef,
            callback: IoServiceInterestCallback,
            notifier: *mut IoObject,
        ) -> IoConnect;
        fn IODeregisterForSystemPower(notifier: *mut IoObject) -> KernReturn;
        fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: isize) -> KernReturn;
        fn IONotificationPortGetRunLoopSource(notify: IoNotificationPortRef) -> CfRunLoopSourceRef;
        fn IONotificationPortDestroy(notify: IoNotificationPortRef);
        fn IOServiceClose(connect: IoConnect) -> KernReturn;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: CfStringRef;
        fn CFRunLoopGetCurrent() -> CfRunLoopRef;
        fn CFRetain(cf: *const c_void) -> *const c_void;
        fn CFRelease(cf: *const c_void);
        fn CFRunLoopAddSource(rl: CfRunLoopRef, source: CfRunLoopSourceRef, mode: CfStringRef);
        fn CFRunLoopRemoveSource(rl: CfRunLoopRef, source: CfRunLoopSourceRef, mode: CfStringRef);
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CfRunLoopRef);
    }

    /// Wrapper allowing a retained `CFRunLoopRef` to be stopped from another
    /// thread (`CFRunLoopStop` is documented thread-safe by CoreFoundation).
    struct SendRunLoop(CfRunLoopRef);

    // SAFETY: CoreFoundation documents `CFRunLoopStop` as thread-safe; we only
    // call `CFRunLoopStop` and release the retained reference after joining the
    // run-loop thread.
    unsafe impl Send for SendRunLoop {}

    struct CallbackCtx {
        root_port: IoConnect,
        slot: Arc<PendingAckSlot>,
        tx: mpsc::Sender<HostEvent>,
    }

    fn io_allow_power_change(port: IoConnect, notification_id: isize) {
        if port != 0 {
            // SAFETY: `port` is a valid `io_connect_t` from
            // `IORegisterForSystemPower`, and `notification_id` was supplied by
            // IOKit for the pending sleep/power-off notification.
            let _kr = unsafe { IOAllowPowerChange(port, notification_id) };
        }
    }

    extern "C" fn power_callback(
        refcon: *mut c_void,
        _service: IoService,
        message_type: u32,
        message_argument: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        // SAFETY: `refcon` points to the `CallbackCtx` owned by the run-loop
        // thread, which outlives `CFRunLoopRun()` and `IODeregisterForSystemPower`.
        let ctx = unsafe { &*(refcon as *const CallbackCtx) };
        let notif_id = message_argument as isize;
        match classify_iokit_message(message_type) {
            PowerAction::AllowImmediately => {
                io_allow_power_change(ctx.root_port, notif_id);
            }
            PowerAction::HoldAndEmit(ev) => {
                ctx.slot.store_pending(notif_id);
                if ctx.tx.try_send(ev).is_err() {
                    // Receiver dropped or queue saturated: do not delay macOS sleep.
                    ctx.slot.ack_pending();
                }
            }
            PowerAction::Emit(ev) => {
                let _sent = ctx.tx.try_send(ev).is_ok();
            }
            PowerAction::Ignore => {}
        }
    }

    struct RunningListener {
        slot: Arc<PendingAckSlot>,
        run_loop: SendRunLoop,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for RunningListener {
        fn drop(&mut self) {
            self.slot.close();
            if !self.run_loop.0.is_null() {
                // SAFETY: `run_loop` was retained with `CFRetain` before being
                // sent to the owner thread; `CFRunLoopStop` is thread-safe.
                unsafe { CFRunLoopStop(self.run_loop.0) };
            }
            if let Some(handle) = self.thread.take() {
                let _joined = handle.join();
            }
            if !self.run_loop.0.is_null() {
                // SAFETY: balances the `CFRetain` performed on the worker thread.
                unsafe { CFRelease(self.run_loop.0.cast_const()) };
                self.run_loop.0 = ptr::null_mut();
            }
        }
    }

    /// macOS IOKit [`ShutdownSource`] backed by `IORegisterForSystemPower`.
    pub(crate) struct MacOsPowerSource {
        rx: mpsc::Receiver<HostEvent>,
        tx: Option<mpsc::Sender<HostEvent>>,
        running: Option<RunningListener>,
    }

    impl MacOsPowerSource {
        /// Creates an unarmed macOS IOKit power-event source.
        #[must_use]
        pub(crate) fn new() -> Self {
            const POWER_EVENT_CAPACITY: usize = 16;
            let (tx, rx) = mpsc::channel(POWER_EVENT_CAPACITY);
            Self {
                rx,
                tx: Some(tx),
                running: None,
            }
        }

        async fn ensure_running(&mut self) -> Result<Arc<PendingAckSlot>, String> {
            if let Some(r) = &self.running {
                return Ok(Arc::clone(&r.slot));
            }
            let tx = self
                .tx
                .take()
                .ok_or_else(|| "macOS power listener already closed".to_owned())?;
            let (ready_tx, ready_rx) =
                oneshot::channel::<Result<(Arc<PendingAckSlot>, SendRunLoop), String>>();

            let handle = std::thread::Builder::new()
                .name("rk-macos-power".to_owned())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let mut notify_port: IoNotificationPortRef = ptr::null_mut();
                    let mut notifier: IoObject = 0;

                    // Pre-create slot with port 0; we patch `root_port` right
                    // after `IORegisterForSystemPower` before adding to the
                    // run loop (so the callback cannot fire yet).
                    let slot = Arc::new(PendingAckSlot::new(0, Arc::new(io_allow_power_change)));
                    let ctx_ptr = Box::into_raw(Box::new(CallbackCtx {
                        root_port: 0,
                        slot: Arc::clone(&slot),
                        tx,
                    }));

                    // SAFETY: all out-pointers are valid stack locals; `ctx_ptr`
                    // remains valid until after `IODeregisterForSystemPower` and
                    // `IONotificationPortDestroy` complete on this thread.
                    let root_port = unsafe {
                        IORegisterForSystemPower(
                            ctx_ptr.cast::<c_void>(),
                            &mut notify_port,
                            power_callback,
                            &mut notifier,
                        )
                    };
                    if root_port == 0 || notify_port.is_null() {
                        // SAFETY: registration failed; callback cannot run.
                        unsafe { drop(Box::from_raw(ctx_ptr)) };
                        let _sent = ready_tx.send(Err(
                            "IORegisterForSystemPower returned 0 (macOS power notifications unavailable)"
                                .to_owned(),
                        ));
                        return;
                    }

                    // SAFETY: the run loop source has not been added yet, so
                    // `power_callback` cannot run concurrently with these writes.
                    unsafe {
                        (*ctx_ptr).root_port = root_port;
                    }
                    {
                        let mut st = slot.lock();
                        st.root_port = root_port;
                    }

                    // SAFETY: `notify_port` is valid; `CFRunLoopGetCurrent()`
                    // returns this thread's run loop; we `CFRetain` it before
                    // handing it across threads.
                    let (rl, source) = unsafe {
                        let rl = CFRunLoopGetCurrent();
                        CFRetain(rl.cast_const());
                        let source = IONotificationPortGetRunLoopSource(notify_port);
                        CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode);
                        (rl, source)
                    };

                    if ready_tx
                        .send(Ok((Arc::clone(&slot), SendRunLoop(rl))))
                        .is_ok()
                    {
                        // SAFETY: runs until `CFRunLoopStop(rl)` is called in Drop.
                        unsafe { CFRunLoopRun() };
                    } else {
                        // SAFETY: owner dropped before receiving `rl`; balance the
                        // `CFRetain(rl)` performed above.
                        unsafe { CFRelease(rl.cast_const()) };
                    }

                    slot.close();
                    // SAFETY: `CFRunLoopRun()` has exited; deregister before
                    // freeing `ctx_ptr`.
                    unsafe {
                        CFRunLoopRemoveSource(rl, source, kCFRunLoopDefaultMode);
                        let _dereg = IODeregisterForSystemPower(&mut notifier);
                        IONotificationPortDestroy(notify_port);
                        let _closed = IOServiceClose(root_port);
                        drop(Box::from_raw(ctx_ptr));
                    }
                })
                .map_err(|e| format!("spawn macOS power listener thread: {e}"))?;

            let (slot, run_loop) = ready_rx.await.map_err(|_closed| {
                "macOS power listener thread exited unexpectedly".to_owned()
            })??;
            self.running = Some(RunningListener {
                slot: Arc::clone(&slot),
                run_loop,
                thread: Some(handle),
            });
            Ok(slot)
        }
    }

    impl ShutdownSource for MacOsPowerSource {
        fn inhibit<'a>(
            &'a mut self,
            lock: &'a InhibitLock,
        ) -> BoxFuture<'a, Result<String, String>> {
            Box::pin(async move {
                let slot = self.ensure_running().await?;
                lock.hold(Box::new(SleepAckToken(slot)));
                Ok("macOS IOKit sleep/wake listener armed".to_owned())
            })
        }

        fn next(&mut self) -> BoxFuture<'_, Option<bool>> {
            Box::pin(async move {
                loop {
                    match self.rx.recv().await? {
                        HostEvent::Shutdown(b) => return Some(b),
                        HostEvent::Sleep(_) => {}
                    }
                }
            })
        }

        fn next_event(&mut self) -> BoxFuture<'_, Option<HostEvent>> {
            Box::pin(async move { self.rx.recv().await })
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use darwin::MacOsPowerSource;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rk_kubelet::node_shutdown::{HostEvent, InhibitLock};

    use super::*;

    #[test]
    fn classifies_iokit_power_messages() {
        assert_eq!(
            classify_iokit_message(K_IO_MESSAGE_CAN_SYSTEM_SLEEP),
            PowerAction::AllowImmediately
        );
        assert_eq!(
            classify_iokit_message(K_IO_MESSAGE_SYSTEM_WILL_SLEEP),
            PowerAction::HoldAndEmit(HostEvent::Sleep(true))
        );
        assert_eq!(
            classify_iokit_message(K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON),
            PowerAction::Emit(HostEvent::Sleep(false))
        );
        assert_eq!(
            classify_iokit_message(K_IO_MESSAGE_SYSTEM_WILL_POWER_OFF),
            PowerAction::HoldAndEmit(HostEvent::Shutdown(true))
        );
        assert_eq!(classify_iokit_message(0x1234_5678), PowerAction::Ignore);
    }

    #[test]
    fn inhibit_lock_release_acks_pending_sleep_notification_once() {
        let acked: Arc<Mutex<Vec<(u32, isize)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&acked);
        let slot = Arc::new(PendingAckSlot::new(
            7,
            Arc::new(move |port, id| rec.lock().unwrap().push((port, id))),
        ));

        let lock = InhibitLock::default();
        lock.hold(Box::new(SleepAckToken(Arc::clone(&slot))));
        slot.store_pending(42);
        assert!(
            acked.lock().unwrap().is_empty(),
            "held until drain finishes"
        );

        assert!(lock.release());
        assert_eq!(*acked.lock().unwrap(), vec![(7, 42)]);

        // Re-arm after wake and verify second sleep acks cleanly too.
        lock.hold(Box::new(SleepAckToken(Arc::clone(&slot))));
        slot.store_pending(99);
        assert!(lock.release());
        assert_eq!(*acked.lock().unwrap(), vec![(7, 42), (7, 99)]);

        // Dropping/closing with nothing pending does not double-ack.
        slot.close();
        assert_eq!(*acked.lock().unwrap(), vec![(7, 42), (7, 99)]);

        // Storing after close acks immediately so macOS is never hung.
        slot.store_pending(123);
        assert_eq!(*acked.lock().unwrap(), vec![(7, 42), (7, 99), (7, 123)]);
    }

    #[test]
    fn second_pending_notification_acks_stale_one_first() {
        let acked: Arc<Mutex<Vec<(u32, isize)>>> = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&acked);
        let slot = Arc::new(PendingAckSlot::new(
            3,
            Arc::new(move |port, id| rec.lock().unwrap().push((port, id))),
        ));

        slot.store_pending(10);
        slot.store_pending(20);
        assert_eq!(*acked.lock().unwrap(), vec![(3, 10)]);
        slot.ack_pending();
        assert_eq!(*acked.lock().unwrap(), vec![(3, 10), (3, 20)]);
    }
}
