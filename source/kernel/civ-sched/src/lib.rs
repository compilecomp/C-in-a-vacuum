// CEP:FILE: source/kernel/civ-sched/src/lib.rs
// CEP:WHAT: Crate root for the CIV scheduler (design.md 3.4): module wiring for the multilevel feedback run queue, the preemption decision, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the queue model, the tick policy, and the error taxonomy behind one no_std surface so the kernel dispatcher depends on a single proof-backed unit with typed failures, and records the candidate-selection mandate (design.md 3.4) at the crate boundary (ticket CEP-95 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-95
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One run queue instance per backing store at a time, enforced by the borrow checker through the &mut [u64] backing store; thread identifiers are opaque u64 values; the crate holds no thread state and no time source (tick counts arrive as arguments).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-sched; cargo kani -p civ-sched (recorded central run 2026-12-01: CS-b21 verified within the declared bounds, CS-b17 through CS-b20 resource-limited with the properties not established and not claimed; logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the dispatch authority's queue model (design.md 3.4; CIV-REQ-004/005); every API treats level indices and thread identifiers as untrusted and fails closed.
//! CIV scheduler queue model (design.md 3.4).
//!
//! A multilevel feedback queue over a caller-provided backing store. Each of
//! the `PRIORITY_LEVELS` levels is a bounded FIFO ring of
//! `CAPACITY_PER_LEVEL` opaque u64 thread identifiers. Dequeue is strict
//! priority (level order) with FIFO order inside a level; demotion and a
//! periodic global boost move threads down and back up; `on_tick` decides
//! quantum preemption from caller-supplied tick counts; load accounting and
//! a work-stealing pair expose balancing primitives.
//!
//! # Candidate selection rationale (design.md 3.4)
//!
//! design.md 3.4 mandates that the final algorithm be selected through
//! measured performance and formal analysis, not fashion. This crate
//! implements one explicit candidate: a multilevel feedback queue with a
//! single-quantum slice and a periodic global boost. The rationale for
//! choosing it as the first candidate:
//! 1. Bounded, allocation-free state: exactly
//!    `PRIORITY_LEVELS * CAPACITY_PER_LEVEL` u64 slots plus O(1) counters,
//!    over caller-provided memory (CIV-REQ-006).
//! 2. Closed-form starvation bound: any runnable thread waits at most
//!    `W = B + (P - 1) * Q` ticks under the hierarchical boost policy
//!    (below), where `P` is the boost-instant population; the bound is
//!    unconditional because the distributed boost always succeeds (ticket
//!    CEP-94), which makes the formal-analysis half of the mandate
//!    tractable now (CIV-REQ-014).
//! 3. Measurable decision paths: dispatch is a pass over
//!    `PRIORITY_LEVELS` occupancy counters and demotion moves one thread
//!    with a bounded in-ring successor shift plus one tail push; both are
//!    countable operations for the PMC-backed receipts the selection
//!    requires (CIV-REQ-015; ticket CEP-91).
//! 4. Feedback without per-thread priority state: CPU-bound threads sink
//!    one level per quantum, interactive threads stay at level 0 with a
//!    `QUANTUM`-tick service bound, and no per-thread priority field exists
//!    to drift out of sync with the queue.
//!
//! The competing candidates (per-CPU priority queues with work stealing,
//! deadline scheduling, NUMA-aware load balancing) remain design.md 3.4
//! candidates: `can_steal` and `steal_highest` are the shared primitives for
//! the per-CPU and NUMA compositions. Ticket CEP-95 tracks the measured
//! selection; until the benchmark receipts exist, this crate is a declared
//! candidate, not the final algorithm.
//!
//! # Starvation bound (documented theorem)
//!
//! Let `B = BOOST_INTERVAL` (the boost cadence, in ticks), `P` be the
//! runnable population at the boost instant, and `Q = QUANTUM`. If the
//! caller invokes `boost_all` every `B` ticks (the hierarchical
//! distribution of ticket CEP-94 is total, so the boost always succeeds and
//! no population voids the bound), and the CPU always dequeues from the
//! highest non-empty level (never idle while runnable), then a thread that
//! stays runnable waits at most `W = B + (P - 1) * Q` ticks for its next
//! slice on this queue: at most `B` ticks to the next boost, then at most
//! `P - 1` threads ahead of it in the distributed concatenation (the
//! shallowest-chunk layout of the boost), each costing at most one quantum,
//! because a thread that runs ahead of the waiter is demoted below it and
//! can only re-enter behind it, at its chunk tail, at a later boost;
//! enqueues land at level tails or in lower levels, so no arrival can cut
//! ahead of a waiter already placed by a boost. With a population of at
//! most `K = CAPACITY_PER_LEVEL` (the level-zero capacity), this is the
//! historical `W = B + (K - 1) * Q`, `64 + 63 * 4 = 316` ticks at the
//! shipped constants; the full-population worst case is
//! `W = B + (TOTAL_CAPACITY - 1) * Q`. The
//! arithmetic composition of the bound is this documentation, not a
//! machine-checked theorem. The premises whose mechanical discharge is
//! registered are strict-priority dequeue (Kani CS-b18) and boost
//! conservation (Kani CS-b19); both harnesses were RUN RESOURCE-LIMITED in
//! the recorded central run (properties not established there and not
//! claimed), so at this increment the bound rests on this documented
//! argument plus the unit-matrix coverage, not on machine-checked premises.
//! Work
//! stealing only removes threads ahead of the waiter, so the bound is
//! preserved under balancing; a failed boost voids the bound until the
//! population drops to capacity and a retry succeeds.
//!
//! # Invariants
//!
//! 1. Level bounds: every level index is checked against
//!    `PRIORITY_LEVELS`; out-of-range indices fail closed with
//!    `SchedError::LevelOutOfRange` and leave the queue unchanged.
//! 2. Capacity: a level ring holds at most `CAPACITY_PER_LEVEL`
//!    identifiers; the next enqueue to a full level fails with
//!    `SchedError::LevelFull` and leaves the queue unchanged.
//! 3. Uniqueness: a thread identifier is queued at most once; a duplicate
//!    enqueue fails with `SchedError::DuplicateThread` and leaves the queue
//!    unchanged. The check is an O(1)-expected probe of the tid-keyed
//!    membership map (ticket CEP-93, closed at this increment: caller-provided
//!    map backing, linear probing with backward-shift deletion, occupancy by
//!    bitmap bit because identifier 0 is legal).
//! 4. Priority dominance: dequeue and steal_highest return only the head
//!    of the lowest-numbered non-empty level; a lower level is never served
//!    while a higher level is non-empty (pinned by test_drain_is_strict_priority_order
//!    and test_fifo_within_level_exact; the registered mechanical check, Kani
//!    CS-b18, is RUN RESOURCE-LIMITED in the recorded central run).
//! 5. FIFO order: within a level, dequeue, demotion, boost, and stealing
//!    preserve the relative order of the threads that remain.
//! 6. Accounting: `runnable_count` equals the sum of the per-level counts
//!    at all times; `watermark` is the maximum `runnable_count` observed
//!    since construction and never decreases.
//! 7. Transactionality: every operation that returns an error leaves the
//!    queue state byte-identical (tests CS-c43, CS-c44, CS-c45, CS-c48,
//!    CS-c49, CS-c51).
//! 8. No panic on any input: all level indices are validated before use,
//!    all ring indices are reduced into the owning level's slot region, and
//!    all counter arithmetic is saturating (pinned by the transactionality
//!    and drain scenarios of the test matrix; the registered mechanical
//!    check, Kani CS-b20, is RUN RESOURCE-LIMITED in the recorded central
//!    run).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.4 surfaces: runnable queues (one RunQueue is one
//! per-CPU run queue when the caller instantiates one per CPU), priority
//! management (the level set and their order), fair scheduling (multilevel
//! feedback with the global boost), preemption (the on_tick quantum
//! decisions), time accounting (caller-supplied tick counts), load
//! balancing primitives (can_steal and steal_highest), load accounting
//! (runnable count, per-level counts, watermark), and the idle-thread
//! handoff (dequeue returning None is the caller's signal to run its idle
//! thread). UNDEFINED at this increment, declared here rather than silently
//! assumed: the per-CPU run-queue composition and cross-CPU locking (needs
//! the design.md 3.5 synchronization increment), CPU affinity masks, CPU
//! migration policy, NUMA topology awareness, scheduling classes beyond the
//! single feedback class (real-time, deadline, fair-share; design.md 3.4),
//! deadline and real-time scheduling, priority inheritance, scheduler
//! statistics beyond the accounting counters, and the idle thread object
//! itself.
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future dependency:
//! civ-thread (design.md 3.3) - this crate treats threads as opaque u64
//! identifiers and deliberately holds no thread state; the dependency edge
//! is civ-sched -> civ-thread only if thread metadata (affinity, class)
//! joins the queue decision, otherwise civ-thread depends on civ-sched. The
//! declaration is recorded here and in the package manifest; no code
//! depends on it. Depended on by: the kernel dispatcher (design.md 3.1) and
//! the per-CPU scheduler instances at integration.
//!
//! # Concurrency
//!
//! A RunQueue is single-owner (the owning CPU) and not Sync or Send beyond
//! the backing store's autotraits; cross-CPU stealing requires the
//! design.md 3.5 synchronization increment to define the locking and
//! memory-ordering contract. This model defines the queue-local
//! linearization points: each public method's effect is atomic with its
//! call (no intermediate observable states; failures mutate nothing), and
//! on_tick is a pure function whose linearization point is the evaluation
//! of the quantum comparison at call entry.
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

pub mod decision;
pub mod error;
pub mod membership;
pub mod run_queue;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_membership;

pub use decision::{on_tick, Decision, QUANTUM};
pub use error::SchedError;
pub use run_queue::{
    RunQueue, BOOST_INTERVAL, CAPACITY_PER_LEVEL, MEMBERSHIP_BACKING_LEN, MEMBERSHIP_BITMAP_WORDS,
    MEMBERSHIP_TABLE_SLOTS, PRIORITY_LEVELS,
};
