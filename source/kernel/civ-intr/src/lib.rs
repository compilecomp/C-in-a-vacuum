// CEP:FILE: source/kernel/civ-intr/src/lib.rs
// CEP:WHAT: Crate root for the CIV interrupt subsystem model (design.md 3.6): module wiring for the x86-64 vector allocator, the IRQ line state machine, the line table with generational identifiers, the deferred work ring, the statistics snapshot, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the vector space, the line lifecycle, the deferred work model, and the accounting behind one no_std surface so the kernel's interrupt boundary depends on a single proof-backed unit with typed failures, and records the hardware-port mandate (real IDT/APIC/IO-APIC/MSI/MSI-X programming, real handler dispatch, IPI scope) at the crate boundary (tickets CEP-110/CEP-111/CEP-112).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-110
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One table instance per set of backing stores at a time, enforced by the borrow checker through the &mut backings; handler tokens are opaque u64 values (no fn pointers exist in the model); the measurement window is caller-advanced (the crate holds no clock); the crate performs no IDT, local-APIC, I/O-APIC, or MSI/MSI-X table programming (ticket CEP-110).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-intr; cargo kani -p civ-intr --harness <name> per harness; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the interrupt boundary of the authority model (design.md 3.6, 1.2); every API treats identifiers, vectors, affinity masks, and handler tokens as untrusted and fails closed.
//! CIV interrupt subsystem model (design.md 3.6).
//!
//! A host-testable model of the interrupt subsystem over caller-provided
//! memory. The x86-64 256-vector space ([`VectorAllocator`]) hands out
//! vector numbers with an explicit reservation policy; the line table
//! ([`IrqTable`]) registers interrupt sources ([`IrqLine`]) behind
//! generational identifiers ([`LineId`]), routes them with affinity
//! masks, records masking intent, bounds handler nesting, counts events
//! saturatingly ([`LineStats`]), detects storms
//! (the [`LineStats::storm`] verdict), and enqueues
//! deferred bottom-half work into a bounded FIFO ring
//! ([`DeferredQueue`]).
//!
//! # Model boundary (tickets CEP-110, CEP-111, CEP-112)
//!
//! This crate is the model, not the port. It performs no IDT loading, no
//! local-APIC or I/O-APIC programming, no MSI/MSI-X table writes, and no
//! inter-processor interrupts. Those are the hardware port's scope
//! (ticket CEP-110, design.md 3.6 and 1.2). Handler dispatch is modeled
//! by opaque nonzero u64 tokens; the real fn-pointer trampolines are
//! ticket CEP-111. IPI broadcast and TLB-shootdown issuance are ticket
//! CEP-112. The port binds the model's decisions (vector numbers,
//! routing masks, mask intent, deferred batches) to hardware entries;
//! the entries themselves are caller-managed state outside this crate.
//!
//! # Invariants
//!
//! 1. Vector uniqueness: the allocator hands out a vector only when its
//!    bit is clear and sets it atomically with the hand-out, so no two
//!    live claims share a vector (Kani `proof_vector_alloc_unique`).
//! 2. Reservation totality: vectors below `RESERVED_LOW` and the
//!    `SYSCALL_VECTOR` are never allocated and never freed into; both
//!    refusals are typed and leave the bitmap bit-identical (Kani
//!    `proof_vector_alloc_unique`).
//! 3. Fail-closed resolution: any u64 line identifier either resolves
//!    exactly or fails closed with `LineIdInvalid`, `LineIdEmpty`, or
//!    `StaleLineId`; no other outcome exists (Kani
//!    `proof_line_id_fail_closed`).
//! 4. Destroy closes access: after `unregister` succeeds, the same
//!    identifier never resolves again within the u32 generation space;
//!    the generation advances past it. Residual: 2^32 unregisters of one
//!    slot wrap the generation to zero and can alias a pre-wrap
//!    generation-zero identifier (recorded here, not silently assumed).
//! 5. Nesting bound: `nesting_depth` never exceeds `NESTING_BOUND`; the
//!    increment at the bound is refused with `NestingOverflow` and
//!    leaves the depth unchanged (Kani `proof_nesting_bound`).
//! 6. Transactionality: every operation that returns an error leaves
//!    the table, the vector bitmap, and the deferred ring byte-identical
//!    (tests across the matrix; the registration revert path is tested
//!    directly).
//! 7. Bounded deferred work: the ring holds at most its fixed capacity;
//!    a deferred raise against a full ring refuses the whole raise with
//!    `DeferredFull` before any accounting (Kani
//!    `proof_deferred_drain_fifo`).
//! 8. FIFO exactness: deferred items drain in exactly the order they
//!    were enqueued, and a drained item cannot be delivered twice (Kani
//!    `proof_deferred_drain_fifo`).
//! 9. No silent accounting: suppressed events (masked or not enabled)
//!    increment the masked-drop counter; delivered events increment the
//!    window and total counters; all counters saturate instead of
//!    wrapping (Kani `proof_storm_verdict_total` for the window path).
//! 10. No panic on any input: all identifier arithmetic is total over
//!     u64, all vector arithmetic is total over u8 (the vector space is
//!     256 and u8 is below it), and all counter arithmetic is saturating
//!     (the Kani harnesses cover the declared bounds).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.6 surfaces: interrupt vector allocation, the
//! line table (registration, routing via affinity masks, masking as
//! recorded intent, acknowledgment accounting, statistics, storm
//! detection), interrupt nesting bounds, and deferred interrupt work
//! with bounded FIFO drain. UNDEFINED at this increment, declared here
//! rather than silently assumed: the real IDT, local-APIC, and I/O-APIC
//! programming including interrupt acknowledgment at the hardware level
//! and MSI/MSI-X table setup (ticket CEP-110, design.md 3.6, 1.2); real
//! handler dispatch through fn-pointer entry points and the per-CPU
//! entry-stack discipline (ticket CEP-111); inter-processor interrupts,
//! broadcast, and TLB shootdown (ticket CEP-112); the timer that
//! advances the storm-detection window; interrupt balancing policy
//! beyond the affinity mask; and shared-line (level-triggered)
//! multiplexing semantics.
//!
//! # Integration points
//!
//! Depends on: nothing. Depended on by: the future kernel interrupt
//! port (ticket CEP-110) and, through it, the exception subsystem
//! (design.md 3.7) which shares the vector space's reserved low range.
//!
//! # Concurrency
//!
//! The table, the allocator, and the ring are single-owner and not
//! `Sync`/`Send` beyond the backing stores' autotraits; the design.md
//! 3.5 synchronization increment defines the locking and memory-ordering
//! contract for cross-CPU interrupt management. The model defines the
//! linearization points: each public method's effect is atomic with its
//! call (no intermediate observable states; failures mutate nothing).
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

pub mod deferred;
pub mod error;
pub mod line;
pub mod stats;
pub mod table;
pub mod vector;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_table;

pub use deferred::{DeferredItem, DeferredQueue};
pub use error::IntrError;
pub use line::{IrqLine, LineConfig, RaiseOutcome, NESTING_BOUND, STORM_THRESHOLD};
pub use stats::LineStats;
pub use table::{IrqTable, LineEntry, LineId};
pub use vector::{
    VectorAllocator, RESERVED_COUNT, RESERVED_LOW, SYSCALL_VECTOR, VECTOR_WORDS, X86_VECTORS,
};
