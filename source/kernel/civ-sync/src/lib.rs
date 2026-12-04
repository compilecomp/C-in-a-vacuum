// CEP:FILE: source/kernel/civ-sync/src/lib.rs
// CEP:WHAT: Crate root for the CIV synchronization models (design.md 3.5): ticket lock, mutex state machine, wait queue, condition variable, semaphore, and the CEP-98 surfaces (read-write lock, barrier, futex-like compare-and-sleep, per-CPU lock slots, lock dependency tracking, RCU/epoch reclamation, and the scheduler-side blocked-thread registry), each with a declared linearization point and modeled memory-ordering contract.
// CEP:WHY: design.md 3.5 mandates that every synchronization primitive define its linearization point and memory-ordering semantics; this crate discharges that mandate at the state-machine level first, so fairness, ownership, bounds, lost-wakeup accounting, mode classification, cycle detection, and reclamation grace are proved properties of the models before the kernel port pays for real atomic instructions (ticket CEP-96 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-96, CEP-98
// CEP:FAILURE: Every primitive operation returns a typed SyncError instead of panicking; failed operations leave state unchanged; no allocation, no I/O, no globals.
// CEP:ASSUMES: The crate is a deterministic single-owner model (see the Model boundary section); real atomic instructions, interleaving, and blocking policy are the kernel port's scope (ticket CEP-96); the library is no_std in every shipped configuration and only the cfg(test) unit-test build links the host harness (the sequence-ceiling witness test in condvar.rs).
// CEP:COST: every public operation O(1) except the O(n) wake paths, the O(waiters) duplicate scans, the O(classes*held_depth + classes^2) lockdep cycle walk, the O(reclaimable) RCU drain, and the O(arrivals) barrier leader release declared per item; all allocation-free.
// CEP:EVIDENCE: cargo test -p civ-sync; cargo kani -p civ-sync; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem holds the concurrency invariants of CIV-REQ-004 (design.md 3.5); every API treats owner, waiter, cpu, and lock-class identifiers as untrusted and fails closed (threat model TM-2).
//! CIV synchronization models.
//!
//! Deterministic, no_std state machines for the design.md 3.5
//! synchronization primitives: a ticket spinlock, a mutex, a FIFO wait
//! queue, a condition variable, a semaphore, plus the CEP-98 surfaces —
//! a read-write lock, a barrier, a futex-like compare-and-sleep, per-CPU
//! lock slots, lock dependency tracking, RCU/epoch reclamation, and the
//! scheduler-side blocked-thread registry that consumes the mutex's and
//! semaphore's would-block results. Every primitive is a
//! model of lock STATE MACHINES and queue SEMANTICS built for
//! verification: each public operation is one linearized state
//! transition whose linearization point, intended x86-64 instruction
//! mapping (design.md 13.2), and modeled Acquire/Release ordering
//! contract are documented on the primitive and on each Rosetta
//! function document (`docs/functions/CS/`).
//!
//! # Model boundary (the honest scope statement)
//!
//! This crate deliberately does NOT emit atomic instructions. Real
//! atomics (`LOCK CMPXCHG`, `XCHG`, `LOCK XADD`, `LOCK INC`), their
//! x86-64 memory-ordering guarantees, retry loops, spinning, interrupt
//! masking, per-CPU variants, and cross-CPU interleaving are the kernel
//! port's scope, tracked as ticket CEP-96. What this crate guarantees
//! is the state-machine content those instructions must realize: which
//! transition is the atomic one (the linearization point), what order
//! the queue semantics impose, and which failure modes fail closed.
//! The port must preserve these properties; the proofs here cover the
//! model, not the interleaving.
//!
//! # Invariants (cross-cutting)
//!
//! 1. Fail closed: every operation returns a typed `SyncError`; no
//!    panic path exists, and all arithmetic is guarded so it cannot
//!    overflow or underflow (proved by the Kani harnesses).
//! 2. Transactional: on every error the primitive's state is
//!    unchanged; there are no partial mutations.
//! 3. Total over untrusted inputs: owner ids, waiter ids, and counts
//!    are untrusted values (threat model TM-2); out-of-range counts,
//!    duplicate waiters, foreign owners, and holder-less releases are
//!    typed errors.
//! 4. FIFO discipline: ticket locks, wait queues, condition variables,
//!    semaphores, rwlock writers, barriers, futex waiters, and the
//!    blocked-thread registry serve waiters in exact arrival order
//!    (proved by the Kani harnesses CS-b22/CS-b24 and pinned by the
//!    per-primitive fairness tests and the CEP-98 matrices).
//! 5. Ownership authority: the mutex's owner field, the rwlock's mode
//!    word, the ticket lock's service counter, the semaphore's bounded
//!    count, and the lockdep's held stack are the sole authorities for
//!    who holds what; nothing else grants access.
//! 6. Grace accounting: the RCU epoch advances only at a reader-free
//!    moment and gates every deferred reclaim (the design.md 3.5.4
//!    quiescent-state condition, discharged by accounting).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.5 surfaces: spinlocks (ticket formulation),
//! mutexes, wait queues, condition variables, semaphores, read-write
//! locks (writer-preferring with queued-writer handoff and the
//! unlock-mismatch classes), barriers (N-party rendezvous with
//! generation counting), the futex-like compare-and-sleep over a
//! caller-owned 32-bit word, per-CPU lock slots with the id-bounds
//! refusal, lock dependency tracking with cycle refusal and the exact
//! cycle path report, RCU/epoch reclamation, and the scheduler-side
//! blocked-thread registry (ticket CEP-98, closed at this increment:
//! the state-machine models are complete; the port-side residuals —
//! real park/unpark and sleeping, the futex bucket table with address
//! keying, timed wait, requeue, priority inheritance and robust
//! handling, cross-CPU RCU grace aggregation, per-thread lockdep
//! tables, and the real atomic instruction sequences — remain the
//! kernel port's scope, ticket CEP-96, ticketed as the CEP-98 ledger
//! row's residual record). UNDEFINED at this increment, declared here
//! rather than silently assumed: atomic primitives as real
//! instructions and every blocking policy (ticket CEP-96). Two further
//! honest bounds: the ticket lock's u64 counters (ticket CEP-97, closed:
//! the width decision is u64) cap its lifetime at 2^64-1 total acquires
//! behind the same fail-closed ceiling, and the condition variable's
//! sequence counter fails closed at 2^64-1 signals.
//!
//! # Concurrency
//!
//! The types are single-owner and not `Sync`/`Send` beyond their
//! backing stores' autotraits; the kernel port (ticket CEP-96) defines
//! the cross-CPU contract that turns each linearized transition into
//! one real atomic instruction.
//!
//! # Testing
//!
//! The crate is `no_std` in every shipped configuration; the
//! `cfg(test)` build re-enables the host test harness so the unit test
//! for the condition-variable sequence ceiling can reach the ceiling
//! through the crate-visible state witness (the same witness the
//! CS-b26 Kani harness uses), because 2^64-1 live signals are outside
//! any test budget. No harness code is compiled into a non-test build.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod barrier;
pub mod blocking;
pub mod condvar;
pub mod error;
pub mod futex;
pub mod lockdep;
pub mod mutex;
pub mod percpu;
pub mod rcu;
pub mod rwlock;
pub mod semaphore;
pub mod ticket_lock;
pub mod wait_queue;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_barrier;
#[cfg(kani)]
mod proofs_lockdep;
#[cfg(kani)]
mod proofs_rwlock;

pub use barrier::{Barrier, BarrierWait};
pub use blocking::{BlockSet, ParkedOn, ParkedRecord};
pub use condvar::CondVar;
pub use error::SyncError;
pub use futex::Futex;
pub use lockdep::LockDep;
pub use mutex::{Mutex, MutexState, RECURSION_LIMIT};
pub use percpu::{PerCpuLock, PerCpuSlot};
pub use rcu::{DeferredEntry, Rcu, RCU_NESTING_LIMIT};
pub use rwlock::{RwLock, RwLockMode};
pub use semaphore::{Semaphore, SEM_MAX};
pub use ticket_lock::{Ticket, TicketLock};
pub use wait_queue::WaitQueue;
