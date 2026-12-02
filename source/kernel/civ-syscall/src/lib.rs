// CEP:FILE: source/kernel/civ-syscall/src/lib.rs
// CEP:WHAT: Crate root for the CIV system-call ABI dispatch model (design.md 12.4 application interfaces, 3.2 process capability table, 9.1 authority system): module wiring for the number registry, the argument validators, the capability gate, the dispatcher with its denial audit, the errno ABI table, the error taxonomy, and the Kani harnesses.
// CEP:WHY: design.md 12.4 makes the system-call ABI a required application interface and design.md 9.1 makes capability validation the authority check every user request passes; wiring them behind one no_std entry gate gives the kernel a single proof-backed dispatch unit that fails closed on every untrusted number, argument, and token before any kernel operation is touched, with the ring-0 hardware entry and the real kernel-op backing declared as tickets CEP-146 and CEP-147 instead of silently assumed.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: The crate is the host-testable dispatch model: every syscall arrives as a CallerArgs value (number, raw argument words, word count) plus a capability token, both supplied by the ring-0 entry that is ticket CEP-146; the caller-scoped capability view and the fd validity delegate are kernel-side trusted inputs provided by the process manager (design.md 3.2) and the descriptor table integration (ticket CEP-147); the crate holds no registers, no stacks, and no kernel-op side effects.
// CEP:COST: compile-time wiring only; the referenced modules carry their own disclosed costs.
// CEP:EVIDENCE: cargo test -p civ-syscall; cargo kani -p civ-syscall (per-harness logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The crate is the kernel's single entry gate for user requests; every number, argument word, and capability token is untrusted (threat model TM-2 malicious caller, TM-3 capability forgery) and every check fails closed with a typed error.
//! CIV system-call ABI dispatch model (design.md 12.4, 3.2, 9.1).
//!
//! A hardware-free model of the kernel's system-call entry gate. The
//! real ring-0 entry (SYSCALL/SYSRET instruction pair, MSR setup,
//! register marshalling, user stack switching) is ticket CEP-146; this
//! crate models everything that gate decides once the raw words are in
//! hand: number classification, per-operation argument validation,
//! capability gating, errno mapping, and denial auditing.
//!
//! # The dispatch pipeline
//!
//! `dispatch::dispatch` runs one fixed pipeline over a request:
//!
//! 1. `number.rs`: the raw u64 number is classified against the closed
//!    registry (eleven operations). An unknown number fails closed as
//!    `SyscallError::UnknownNumber` and never reaches argument
//!    validation, so an untrusted number cannot smuggle a request past
//!    the registry.
//! 2. `args.rs`: the raw words are validated per operation (exact
//!    arity, fd bounds plus the caller-supplied fd validity delegate,
//!    the user address window for pointer/length pairs, alignment,
//!    nonzero and bounded lengths and counts). Every rejection is a
//!    typed `SyscallError` arm.
//! 3. `gate.rs`: the presented capability token is checked against the
//!    caller-scoped capability view (design.md 3.2 process capability
//!    table, 9.1 capability validation). No token, wrong class, or
//!    stale generation fails closed.
//! 4. Only then is the request routed to a modeled `SyscallOutcome`
//!    echoing the validated request; the real kernel operations behind
//!    the outcomes are ticket CEP-147.
//!
//! Each attempt is recorded in the denial audit before the pipeline
//! early-returns, so every dispatch attempt lands in exactly one
//! outcome class (`Allowed`, `DeniedValidation`, `DeniedCapability`,
//! `UnknownNumber`).
//!
//! # Address window model
//!
//! The model's user address window is the lower canonical half
//! `[0, USER_TOP)` with `USER_TOP = 2^47`, the kernel half starting at
//! `KERNEL_BASE = 2^64 - 2^47`, and the canonical hole between them.
//! A pointer in the kernel half rejects as `BadPointer`, a pointer in
//! the hole as `NonCanonical`, and a (pointer, length) pair whose sum
//! wraps the u64 or leaves the user window rejects as `BadLength`.
//! Buffers must additionally be `BUF_ALIGNMENT` (eight-byte) aligned
//! and memory mappings page-aligned with page-multiple lengths; the
//! ABI compatibility policy (ticket CEP-148) owns any relaxation of
//! these model contracts.
//!
//! # Capability gate model
//!
//! The caller's capability set arrives as a bounded caller-provided
//! view of `(class, generation)` entries, one per slot, trusted because
//! the process manager (design.md 3.2) maintains it. The presented
//! token is a u64 packing the slot index in the low half and the
//! handle generation in the high half. The gate allows exactly the
//! tokens that decode to a live slot of the required capability class
//! with the current generation; every other token in the full u64
//! space denies (threat model TM-2, TM-3: the token is a guessable bit
//! pattern, never an authority by itself).
//!
//! # Errno ABI
//!
//! `errno.rs` maps every `SyscallError` variant to a stable u32 errno
//! from the CIV block `[ERRNO_BASE, ERRNO_LIMIT)`. The mapping is
//! total and injective on the variant set (Kani harness CS-e34); the
//! errno value identifies the error class, not the payload. The
//! versioning and compatibility policy for this table is ticket
//! CEP-148 per design.md 12.4.
//!
//! # Audit model
//!
//! The audit keeps four u32 counters, one per outcome class, with a
//! saturating increment: a counter increments exactly once per attempt
//! in its class until it reaches `u32::MAX`, then holds (Kani harness
//! CS-e35). Saturation is the documented bound: the audit trades
//! wraparound silence for a stuck maximum, and the value is a denial
//! statistic, never an access decision.
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `SyscallError`. No path
//! panics; the dispatch pipeline is total over the full symbolic u64
//! number space (Kani harness CS-e31). Validation and gate denials
//! mutate nothing except the audit counters, and the audit is
//! fail-safe monotone: no denial path can decrease a counter.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 12.4/3.2/9.1 surfaces: the closed syscall
//! number registry with typed unknown classification, per-op argument
//! validation (arity, fd, pointer/length window, alignment, counts),
//! capability-class gating with generation staleness, the errno
//! stability table, and the saturating denial audit. UNDEFINED at this
//! increment, declared rather than silently assumed: the ring-0
//! hardware entry (CEP-146), the real kernel-op backing and its
//! descriptor and IPC validation (CEP-147), the ABI versioning and
//! compatibility policy (CEP-148), variable-arity syscalls beyond the
//! modeled four-word window, multiplexed syscall flags grammars, and
//! multi-CPU audit locking (design.md 3.5 synchronization increment).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future wiring:
//! the ring-0 entry of ticket CEP-146 (produces `CallerArgs` and the
//! token), the kernel-op backing of ticket CEP-147 (consumes
//! `SyscallOutcome`; supplies the fd validity delegate and the
//! capability view from civ-proc per design.md 3.2), and the ABI
//! versioning policy of ticket CEP-148. Depended on by: the user
//! runtime (design.md 12.1) and every user-space API surface
//! (design.md 12.4) through the single dispatch entry.
//!
//! # Concurrency
//!
//! The model is single-threaded by construction: every function takes
//! its state by shared or exclusive reference and performs no interior
//! mutation beyond the documented audit counters. Cross-CPU dispatch
//! serialization and audit locking are the design.md 3.5
//! synchronization increment, not this crate.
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

pub mod args;
pub mod dispatch;
pub mod errno;
pub mod error;
pub mod gate;
pub mod number;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_args;

#[cfg(kani)]
mod proofs_audit;

#[cfg(kani)]
mod proofs_errno;

#[cfg(kani)]
mod proofs_gate;

pub use args::CallerArgs;
pub use dispatch::{dispatch, Audit, OutcomeClass, SyscallOutcome};
pub use error::SyscallError;
pub use gate::{CapEntry, CapabilityView, OpCapability, TOKEN_NONE};
pub use number::{Nr, NrClass, Op};
