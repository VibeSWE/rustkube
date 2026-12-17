//! # `rk-stream` — SPDY/3.1 + WebSocket streaming for exec, attach and port-forward
//!
//! Track 02 §2.5. Every client-facing streaming transport Kubernetes speaks is
//! implemented here and reduced to one protocol-neutral vocabulary:
//!
//! ```text
//!  SPDY/3.1 (Upgrade: SPDY/3.1)            ┐
//!  WS v5/v4/v3/v2/v1.channel.k8s.io         ├─▶ ChannelSet { stdin, stdout, stderr,
//!  WS v4.channel.k8s.io (port-forward)      │                error/status, resize, close }
//!  WS SPDY/3.1+portforward.k8s.io (tunnel)  ┘
//! ```
//!
//! * [`spdy`] — a real SPDY/3.1 implementation (control + data frames, preset-dictionary
//!   zlib header blocks, stream state machine with `FLAG_FIN` half-close, stream and
//!   session flow control) that interoperates with Go `moby/spdystream` in both client and
//!   server roles (`tests/interop_go/`).
//! * [`ws`] — RFC 6455 framing, `v1`–`v5.channel.k8s.io` (resize, JSON `Status`, KEP-4006
//!   `[255, ch]` CLOSE), `v4.channel.k8s.io` port-forward port prefixes, and the
//!   SPDY-over-WebSocket tunnel.
//! * [`channel`] — [`ChannelSet`], [`ChannelMsg`], protocol negotiation and `Status` helpers.
//!
//! ## Efficiency rules
//!
//! * Runtime-agnostic: only `tokio`'s I/O traits and bounded `mpsc`; nothing is spawned.
//!   WebSocket exec arms Tokio timers only for backpressure probes, Pong/write deadlines
//!   and a full writer queue: ordinary traffic and an ordinary Close need no time driver.
//! * Bounded memory everywhere: one in-flight frame per reader, per-stream receive
//!   buffers capped at the advertised window, a capped shared write buffer, capped header
//!   blocks and WebSocket messages, and `mpsc` capacities on every [`ChannelSet`].
//! * SPDY outbound header compression uses stored deflate blocks (no deflate state), and
//!   inbound uses a 32 KiB `miniz_oxide` window seeded with the SPDY dictionary (ADR-021).
//! * `#![forbid(unsafe_code)]` (workspace lint).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod channel;
mod error;
pub mod spdy;
mod util;
pub mod ws;

pub use channel::{Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize};
pub use error::{Error, Result};
pub use spdy::session::Role;
