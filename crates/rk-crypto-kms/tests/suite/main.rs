//! Consolidated integration suite for `rk-crypto-kms`.
//!
//! * `raft_disk`   — exit criterion 1: zero plaintext Secret bytes in `.wal` / `.chk`.
//! * `rotation`    — exit criterion 2: online rotation across keys and providers, key
//!   removal, CAS safety under concurrent writers.
//! * `fail_closed` — exit criterion 3: unknown key id / prefix / version, tampering,
//!   transplant, unavailable or unhealthy KMS.
//! * `roundtrip`   — `get` / `list_page` / `txn` / `batch_txn` / watch round trips.
//! * `kms_socket`  — gRPC-over-HTTP/2 Unix-socket KMS v2 transport against an
//!   independent HTTP/2 server (h2), deadlines, stalled connects, sanitized errors.
//! * `upstream`    — byte compatibility with genuine kube-apiserver KMS v2 objects.
//! * `kms_semantics` — cold self-test, key-id consistency, lock-free KMS I/O, DEK
//!   cache keying / invalidation / generation guard / TTL.
//! * `fence_and_watch` — rotation drains old-key writers; live-config watches that
//!   never leak ciphertext nor drop an event.
//! * `review_r3` — cancellation-safe fence, fenced rotation rewrites, refresh before
//!   epoch, passthrough checks on txn results, deadline-bounded single-flight KMS
//!   calls, `Encrypt` failure invalidation, status / DEK cache bookkeeping, TTL guard.
//! * `review_r4` — Astra 6.2 R3 findings: real-waker drain wakeups (park race,
//!   multi-drain cancellation), cancelled-write reaping, status generations (discarded
//!   refresh, post-fence writers, invalidation vs. older polls), detached in-flight
//!   `Encrypt`, one shared write deadline, exact 32 KiB annotations, rotation TTL guard.
//! * `review_r5` — Astra 6.2 R4 findings: health-witnessed rotation epochs, `Status`
//!   flights detached at publication, drain-waiter cleanup, > 256 stored annotation
//!   keys readable and rotatable, TTL guard on every rotation attempt.
//! * `review_r6` — Astra 6.2 R5 findings: rotation witnesses re-validated after the
//!   drain, before every rewrite and after the scan (key-epoch catches `A -> B -> A`),
//!   and same-key write-path polls never superseding a forced `Status` refresh; (R7/R8)
//!   delayed `Status` replies disagreeing with an in-flight publication re-poll.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::large_futures,
    clippy::needless_pass_by_value
)]

mod common;
mod fail_closed;
mod fence_and_watch;
mod kms_semantics;
#[cfg(unix)]
mod kms_socket;
#[cfg(target_os = "linux")]
mod raft_disk;
mod review_r3;
mod review_r4;
mod review_r5;
mod review_r6;
mod rotation;
mod roundtrip;
mod upstream;
