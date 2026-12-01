// CEP:FILE: source/kernel/civ-heap/src/lib.rs
// CEP:WHAT: Crate root for the CIV kernel heap (design.md 4.3): the slab allocator with generational slot handles, the power-of-two size-class table, the safe slot-byte view, the security modes, the constructor and destructor hooks, and the error taxonomy, behind one no_std surface.
// CEP:WHY: Wires the design.md 4.3 kernel-heap components that exist at this increment behind a single verified unit with a single error type, so kernel callers depend on one checked allocation boundary instead of per-caller ad-hoc object pools.
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-103
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One slab instance per backing store and metadata slice at a time; enforced by the borrow checker through the exclusive mutable borrows. Handles are opaque u64 values; holders cannot inspect slot internals beyond the API.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-heap; cargo kani -p civ-heap (harnesses registered in verification/proof-registry.json); registry entries MEM-a41..MEM-a55.
// CEP:SECURITY: All caller inputs are treated as untrusted (security/threat_model.md TM-1, TM-2, TM-3); every API is total and returns typed errors, and the double-free and use-after-free obligations of design.md 4.5 are discharged at this crate's boundary.
//! CIV kernel heap.
//!
//! A slab allocator over caller-provided memory (standards 25.5 allocation
//! policy): each [`Slab`] hands out fixed-size object slots carved from a
//! caller-owned byte backing store, tracks per-slot generation and
//! occupancy in a caller-owned metadata slice, and threads its intrusive
//! LIFO free list through the free slots' own bytes. Allocation
//! references are [`SlotHandle`] values (slot index plus generation);
//! freeing and accessing a slot validate the full handle, so double
//! frees, stale handles, and forged u64 values fail closed.
//! [`SizeClassTable`] maps request sizes to the power-of-two classes
//! (8..=2048 bytes) that determine slab geometry.
//!
//! # design.md 4.3 component mapping
//!
//! 1. Slab allocator: [`Slab`] (O(1) alloc/free via the intrusive list).
//! 2. Size-class allocator: [`SizeClassTable`] plus per-class [`Slab`]
//!    instances built by the caller; the per-class front end that owns
//!    the slab instances is tracked as ticket CEP-106. Slab object sizes
//!    are currently capped at [`SlabConfig::MAX_OBJECT_SIZE`] (512 bytes),
//!    so the 1024- and 2048-byte classes satisfy the routing contract only
//!    (they classify requests and reject oversized ones); slab backing for
//!    them is part of the CEP-106 front-end scope.
//! 3. Large-object allocator: integration point only; requests above
//!    [`SizeClassTable::MAX_CLASS_SIZE`] are rejected with
//!    [`HeapError::RequestTooLarge`] and must route there (ticket
//!    CEP-104).
//! 4. Per-CPU caches: deferred beyond this increment (ticket CEP-103);
//!    the slab is single-owner and defines no ordering contract.
//! 5. Object constructors and destructors: modeled as init and finalize
//!    hooks ([`Slab::alloc_with_init`], [`Slab::free_with_finalize`]);
//!    typed kernel-object wiring is tracked as ticket CEP-105.
//! 6. Allocation metadata: [`SlotMeta`] (generation plus occupancy per
//!    slot) in the caller-provided metadata slice.
//! 7. Lifetime validation: the generational check in every handle
//!    validation ([`Slab::free`], [`Slab::slot_mut`]).
//! 8. Memory statistics: [`Slab::live_count`], [`Slab::free_count`],
//!    [`Slab::capacity`], and the independent [`Slab::live_popcount`]
//!    witness; cross-slab aggregation is tracked as ticket CEP-106.
//!
//! # Invariants
//!
//! 1. Backing and metadata lengths equal the configuration exactly:
//!    `backing.len() == object_size * capacity` and
//!    `meta.len() == capacity`, validated at construction and invariant
//!    thereafter.
//! 2. Accounting: `live_count + free_count == capacity` at every
//!    observable program point, and `live_count == live_popcount()`
//!    (the counter and the metadata scan agree; disagreement is
//!    detectable corruption, not silent failure).
//! 3. Free-list integrity: the intrusive list starting at the slab's
//!    free head covers exactly the unallocated slots, each exactly
//!    once, and every link is either the end sentinel or an in-range
//!    slot index.
//! 4. Ownership: a slot is either free (on the list) or owned by exactly
//!    one live handle; freeing a non-live slot is refused with
//!    [`HeapError::SlotNotLive`] and leaves state unchanged.
//! 5. Lifetime: freeing advances the slot's generation, so every
//!    outstanding handle for the freed epoch fails validation.
//!    Residual: after 2^32 frees of one slot the u32 generation wraps,
//!    so a pre-wrap handle can alias the slot (recorded in
//!    security/threat_model.md TM-3, mirroring the capability table;
//!    not silently assumed).
//! 6. No panic on any input: all arithmetic is checked or
//!    invariant-bounded, and all byte access goes through
//!    [`SlotBytes`], which is total.
//!
//! # Security modes (design.md 1.3)
//!
//! Zero-on-alloc clears every slot byte before the caller receives the
//! slot, preventing disclosure of prior contents. Poison-on-free fills
//! freed slots with [`POISON_BYTE`] (0xAA). Poisoning is a debug
//! contract that surfaces use-after-free writes during bring-up and
//! testing; it is not a security guarantee, because the pattern is
//! public and reproducible by an attacker. With zero-on-alloc disabled,
//! a fresh allocation surfaces the backing store's prior bytes 8..object
//! size plus the slab-written free-list link in bytes 0..8 (a slot
//! index); that bounded internal-state disclosure is the documented
//! residual of the off mode.
//!
//! # Concurrency
//!
//! The slab is single-owner and not `Sync`/`Send` beyond the backing
//! slices' autotraits. Per-CPU caches (design.md 4.3) are a later
//! increment (ticket CEP-103) and will define their own ordering
//! contract; this crate makes no atomicity promises of its own.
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

pub mod bytes;
pub mod classes;
pub mod config;
pub mod error;
pub mod slab;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_classes;
#[cfg(kani)]
mod proofs_integrity;

pub use bytes::SlotBytes;
pub use classes::SizeClassTable;
pub use config::SlabConfig;
pub use error::HeapError;
pub use slab::{Slab, SlotFinalizeFn, SlotHandle, SlotInitFn, SlotMeta, POISON_BYTE};
