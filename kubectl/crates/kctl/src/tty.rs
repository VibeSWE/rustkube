//! Cross-platform raw-TTY session guard, resize stream, and shutdown signals.

use std::future::Future;
use std::io::{IsTerminal as _, Write};
use std::pin::pin;
#[cfg(any(unix, windows))]
use std::sync::Once;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};
use std::task::Poll;
#[cfg(windows)]
use std::time::Duration;

use kctl_cmd_stream::ResizeEvent;
#[cfg(unix)]
use rustix::termios::{OptionalActions, Termios};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc::Receiver;

#[cfg(unix)]
static SAVED_TERMIOS: OnceLock<Mutex<Option<Termios>>> = OnceLock::new();

#[cfg(windows)]
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(any(unix, windows))]
static PANIC_HOOK_ONCE: Once = Once::new();

/// Result of awaiting the first ready future in [`select2`].
pub(crate) enum Select2<A, B> {
    /// The first future completed first.
    First(A),
    /// The second future completed first.
    Second(B),
}

/// Polls two futures concurrently until one completes without requiring Tokio's `macros` feature.
pub(crate) async fn select2<F1, F2>(first: F1, second: F2) -> Select2<F1::Output, F2::Output>
where
    F1: Future,
    F2: Future,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = first.as_mut().poll(cx) {
            return Poll::Ready(Select2::First(value));
        }
        if let Poll::Ready(value) = second.as_mut().poll(cx) {
            return Poll::Ready(Select2::Second(value));
        }
        Poll::Pending
    })
    .await
}

/// RAII guard for an interactive raw-mode terminal session.
///
/// Restores the original terminal mode on drop and via a one-shot panic hook
/// (required because release builds use `panic = "abort"`).
pub(crate) struct TerminalSession {
    _private: (),
}

impl TerminalSession {
    /// Enters raw mode when `requested_tty` is `true` and standard input is a terminal.
    ///
    /// Writes upstream's diagnostic to `err` and returns `None` when stdin is not a
    /// terminal (or on unsupported platforms), signaling callers to downgrade `tty` to `false`.
    pub(crate) fn enter(requested_tty: bool, err: &mut impl Write) -> Option<Self> {
        if !requested_tty {
            return None;
        }
        if !std::io::stdin().is_terminal() {
            let _sent = err.write_all(
                b"Unable to use a TTY - input is not a terminal or the right kind of file\n",
            );
            return None;
        }
        enter_platform(err)
    }

    /// Queries the current terminal dimensions when both width and height are non-zero.
    #[allow(clippy::unused_self)]
    pub(crate) fn current_size(&self) -> Option<ResizeEvent> {
        query_terminal_size()
    }

    /// Spawns a bounded channel emitting the initial terminal size followed by changes.
    pub(crate) fn spawn_resize_stream(&self) -> Receiver<ResizeEvent> {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let initial = self.current_size();
        if let Some(event) = initial {
            let _sent = tx.try_send(event);
        }
        spawn_resize_watcher(tx, initial);
        rx
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        restore_global();
    }
}

/// Restores any globally saved terminal mode. Idempotent and panic-free.
pub(crate) fn restore_global() {
    #[cfg(unix)]
    {
        let saved = saved_termios()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(termios) = saved {
            let stdin = std::io::stdin();
            let _restored = rustix::termios::tcsetattr(&stdin, OptionalActions::Now, &termios);
        }
    }
    #[cfg(windows)]
    {
        if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
            let _restored = crossterm::terminal::disable_raw_mode();
        }
    }
}

/// Waits for a process termination signal, restores terminal state, and returns the exit code.
///
/// In raw mode `Ctrl-C` is delivered on stdin as `0x03`, so `SIGINT` / console `Ctrl-C`
/// is left unhandled here and forwarded to the remote container instead.
pub(crate) async fn wait_for_terminate_signal(in_raw_mode: bool) -> u8 {
    #[cfg(unix)]
    {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        let mut sigint = if in_raw_mode {
            None
        } else {
            signal(SignalKind::interrupt()).ok()
        };
        let code = std::future::poll_fn(|cx| {
            if let Some(stream) = sigint.as_mut() {
                if matches!(stream.poll_recv(cx), Poll::Ready(Some(()))) {
                    return Poll::Ready(130u8);
                }
            }
            if let Some(stream) = sigterm.as_mut() {
                if matches!(stream.poll_recv(cx), Poll::Ready(Some(()))) {
                    return Poll::Ready(143u8);
                }
            }
            if let Some(stream) = sighup.as_mut() {
                if matches!(stream.poll_recv(cx), Poll::Ready(Some(()))) {
                    return Poll::Ready(129u8);
                }
            }
            Poll::Pending
        })
        .await;
        restore_global();
        code
    }
    #[cfg(windows)]
    {
        if in_raw_mode {
            return std::future::pending::<u8>().await;
        }
        if tokio::signal::ctrl_c().await.is_ok() {
            restore_global();
            return 130;
        }
        std::future::pending::<u8>().await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = in_raw_mode;
        std::future::pending::<u8>().await
    }
}

#[cfg(unix)]
fn saved_termios() -> &'static Mutex<Option<Termios>> {
    SAVED_TERMIOS.get_or_init(|| Mutex::new(None))
}

#[cfg(any(unix, windows))]
fn install_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_global();
            prev(info);
        }));
    });
}

#[cfg(unix)]
fn enter_platform(_err: &mut impl Write) -> Option<TerminalSession> {
    let stdin = std::io::stdin();
    let Ok(original) = rustix::termios::tcgetattr(&stdin) else {
        return None;
    };
    let mut raw = original.clone();
    raw.make_raw();
    install_panic_hook();
    if rustix::termios::tcsetattr(&stdin, OptionalActions::Now, &raw).is_err() {
        return None;
    }
    let mut guard = saved_termios()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(original);
    drop(guard);
    Some(TerminalSession { _private: () })
}

#[cfg(windows)]
fn enter_platform(_err: &mut impl Write) -> Option<TerminalSession> {
    install_panic_hook();
    if crossterm::terminal::enable_raw_mode().is_err() {
        return None;
    }
    RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
    Some(TerminalSession { _private: () })
}

#[cfg(not(any(unix, windows)))]
fn enter_platform(err: &mut impl Write) -> Option<TerminalSession> {
    let _sent = err.write_all(b"Unable to use a TTY - unsupported platform\n");
    None
}

#[cfg(unix)]
fn query_terminal_size() -> Option<ResizeEvent> {
    let stdout = std::io::stdout();
    let stdin = std::io::stdin();
    let ws = rustix::termios::tcgetwinsize(&stdout)
        .or_else(|_| rustix::termios::tcgetwinsize(&stdin))
        .ok()?;
    (ws.ws_col > 0 && ws.ws_row > 0).then_some(ResizeEvent {
        width: ws.ws_col,
        height: ws.ws_row,
    })
}

#[cfg(windows)]
fn query_terminal_size() -> Option<ResizeEvent> {
    let (width, height) = crossterm::terminal::size().ok()?;
    (width > 0 && height > 0).then_some(ResizeEvent { width, height })
}

#[cfg(not(any(unix, windows)))]
fn query_terminal_size() -> Option<ResizeEvent> {
    None
}

#[cfg(unix)]
fn spawn_resize_watcher(tx: tokio::sync::mpsc::Sender<ResizeEvent>, mut last: Option<ResizeEvent>) {
    // Register SIGWINCH synchronously before spawning so early resizes are not missed.
    let Ok(mut sigwinch) = signal(SignalKind::window_change()) else {
        return;
    };
    drop(tokio::spawn(async move {
        while let Select2::First(Some(())) = select2(sigwinch.recv(), tx.closed()).await {
            let Some(next) = query_terminal_size() else {
                continue;
            };
            if last != Some(next) {
                if tx.send(next).await.is_err() {
                    break;
                }
                last = Some(next);
            }
        }
    }));
}

#[cfg(windows)]
fn spawn_resize_watcher(tx: tokio::sync::mpsc::Sender<ResizeEvent>, mut last: Option<ResizeEvent>) {
    // Poll console size instead of enabling crossterm::event so raw stdin bytes are not stolen.
    drop(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(150));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let _ = ticker.tick().await;
        while let Select2::First(_) = select2(ticker.tick(), tx.closed()).await {
            let Some(next) = query_terminal_size() else {
                continue;
            };
            if last != Some(next) {
                if tx.send(next).await.is_err() {
                    break;
                }
                last = Some(next);
            }
        }
    }));
}

#[cfg(not(any(unix, windows)))]
fn spawn_resize_watcher(_tx: tokio::sync::mpsc::Sender<ResizeEvent>, _last: Option<ResizeEvent>) {}
