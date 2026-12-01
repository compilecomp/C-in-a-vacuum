// CEP:FILE: source/kernel/civ-klog/src/lib.rs
// CEP:WHAT: Crate root for the CIV kernel logging crate (design.md 3.1 kernel logging, kernel assertions, kernel panic handling; design.md 17.2 crash recorder): module wiring for the record layer, the codec, the log ring, the rate limiter, the assertion decision, the crash recorder, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the fixed-format record model behind one no_std surface so the kernel logging path depends on a single proof-backed unit with typed failures, and records the port boundary (serial sink, real abort, crash-dump writer) at the crate boundary (ticket CEP-119, CEP-120, CEP-121 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-119
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One logger instance per backing store at a time, enforced by the borrow checker; the crate holds no time source (ticks arrive as arguments) and no I/O (the sink is the port's scope).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-klog; cargo kani -p civ-klog per-harness runs (logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the kernel's diagnostics authority (design.md 3.1; CIV-REQ-009-class diagnostics): every API treats decoded bytes and codec inputs as untrusted and fails closed.
//! CIV kernel logging (design.md 3.1; 17.2).
//!
//! Fixed-format kernel logging, kernel assertions, and panic recording:
//! a bounded ring of 40-byte records over caller-provided backing, a
//! total fail-closed codec, per-key rate limiting, the assertion
//! decision model, and the crash recorder for panic evidence.
//!
//! # Primary design decision: fixed-format records only
//!
//! Kernel logging paths perform no dynamic formatting (no `format!`,
//! no string building, no printf-family machinery) per design.md 3.1
//! (kernel logging is infrastructure, not a diagnostics printer) and
//! design.md 16.3 (optimization requirements: reduced allocation,
//! reduced memory copying; formatting is hidden cost under standards
//! Law 1). Every record is exactly the [`LogRecord`] structure: an
//! enumerated level, an enumerated facility, one sequence, one
//! timestamp token, one registered message id, and two fixed u64
//! arguments whose semantics are defined per message id (the named
//! constants in `record`). Rendering records into human-readable text
//! is the offline reader's job (the crash-dump tooling), never the
//! kernel's. This is a standing constraint, not an increment
//! limitation: any proposal to add formatting to a kernel logging
//! path must justify its cost against this record.
//!
//! # Overflow policies (documented decisions)
//!
//! Two bounded stores, two deliberate trade-offs:
//!
//! 1. The log ring (`KernelLog`) defaults to
//!    [`OverflowPolicy::EvictOldest`]: under pressure the newest
//!    evidence wins, because post-mortem debugging (design.md 17.2)
//!    needs the records closest to the failure; every eviction is
//!    counted (saturating), so the loss is visible, never silent.
//!    [`OverflowPolicy::FailClosed`] is available for callers whose
//!    contract cannot tolerate loss.
//! 2. The crash recorder (`CrashRecorder`) is first-come-first-kept:
//!    the earliest records of a panic cascade are the root cause, so
//!    the store refuses (fail closed, saturating refused counter)
//!    instead of evicting. The newest-wins ring and the first-wins
//!    crash store are opposite policies on purpose; both are bounded
//!    and both count what they drop or refuse.
//!
//! # Invariants
//!
//! 1. Record shape: every stored record is a [`LogRecord`] built from
//!    the closed level and facility sets; no text field exists.
//! 2. Codec totality: `decode(encode(record))` is the identity for
//!    every record; decode of any 40 bytes is total, never panics,
//!    and fails closed with a typed error for a wrong length, a
//!    nonzero reserved byte, or an unknown level or facility
//!    discriminant (Kani CS-b47).
//! 3. Sequence monotonicity: the ring assigns sequences internally;
//!    every successful log's sequence is strictly greater than the
//!    previous one; the u64 ceiling refuses with
//!    [`KlogError::SequenceOverflow`] and never wraps (Kani CS-b48).
//! 4. Ring bound: the live length never exceeds the backing capacity;
//!    drain yields records in FIFO order, exactly the log order
//!    (Kani CS-b48).
//! 5. Rate-limit exactness: a [`RateVerdict::DropByRateLimit`] verdict
//!    happens only when the key's window count is at
//!    `RATE_LIMIT_PER_WINDOW`, never below it; a drop changes no
//!    window accounting (only the saturating drop counter); errors
//!    change nothing (Kani CS-b49).
//! 6. Assertion totality: `check` maps each condition value to exactly
//!    one outcome and carries the pair or the failure evidence
//!    verbatim (Kani CS-b50).
//! 7. Crash-store boundedness: the store never exceeds
//!    `CRASH_CAPACITY`; the refusal is typed and counted; drain is
//!    FIFO (Kani CS-b51).
//! 8. Transactionality: every operation that returns an error leaves
//!    the target structure byte-identical (tests CS-c104, CS-c105,
//!    CS-c106, CS-c107, CS-c109).
//! 9. Panic freedom: all indexing follows validated lengths and
//!    constants, all ring arithmetic is modulo a validated nonzero
//!    capacity, and all counter arithmetic is ceiling-guarded (the
//!    sequence), checked, or saturating (Kani CS-b47 through CS-b51).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.1/17.2 surfaces: kernel logging (the
//! record, ring, codec, rate limiter), kernel assertions (the decision
//! model and its crash-recorder evidence), kernel panic handling's
//! recording half (the crash recorder and its FIFO drain), and the
//! message-id registry core set. UNDEFINED at this increment, declared
//! here rather than silently assumed: the real panic abort and the
//! serial console sink (the port, ticket CEP-119), the PanicReason
//! unification with civ-exn (duplicated taxonomy, ticket CEP-120), the
//! crash-dump writer to persistent storage (ticket CEP-121), the
//! cross-CPU locking and interrupt masking for the logging path
//! (ticket CEP-119), kernel tracing (design.md 3.1, separate surface),
//! and kernel resource accounting (design.md 3.1, separate surface).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future
//! synchronization (not a dependency): civ-exn (design.md 3.1) - the
//! PanicReason taxonomy is duplicated here with a documented
//! keep-in-sync obligation (ticket CEP-120); this crate deliberately
//! imports nothing so the panic path pays no dependency edge.
//! Depended on by: the kernel logging port (serial sink, ticket
//! CEP-119), the crash-dump writer (ticket CEP-121), and every kernel
//! crate's logging call sites through the facility enumeration.
//!
//! # Concurrency
//!
//! A KernelLog, RateLimiter, and CrashRecorder are single-owner and
//! not Sync or Send beyond their fields' autotraits; the cross-CPU and
//! interrupt-context serialization (spinlock guarding the ring, per-CPU
//! buffers, or a dedicated log CPU) is the port's scope (ticket
//! CEP-119). This model defines the local linearization points: each
//! public method's effect is atomic with its call (no intermediate
//! observable states; failures mutate nothing), and the assertion
//! decision is a pure function whose linearization point is its
//! evaluation.
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod assert;
pub mod codec;
pub mod crash;
pub mod error;
pub mod log;
pub mod rate;
pub mod record;

#[cfg(kani)]
mod proofs;

pub use assert::{check, AssertionFailure, AssertionOutcome, ARG_MASK};
pub use codec::{decode, encode, RECORD_BYTES};
pub use crash::{CrashRecorder, PanicReason, PanicRecord, CRASH_CAPACITY};
pub use error::KlogError;
pub use log::{Drain, KernelLog, OverflowPolicy, FIRST_SEQUENCE, MIN_RING_CAPACITY};
pub use rate::{
    drop_record_fields, RateLimiter, RateVerdict, RATE_LIMIT_PER_WINDOW, RATE_TABLE_SLOTS,
    RATE_WINDOW_TICKS,
};
pub use record::{LogFacility, LogLevel, LogRecord, MSG_CORE_LIMIT, MSG_RESERVED_ZERO};
