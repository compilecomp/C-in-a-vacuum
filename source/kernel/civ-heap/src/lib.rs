// CEP:FILE: source/kernel/civ-heap/src/lib.rs
// CEP:WHAT: Crate root for the CIV kernel heap (design.md 4.3): the slab allocator with generational slot handles, the power-of-two size-class table, the safe slot-byte view, the security modes, the constructor and destructor hooks and their typed registration surface, the frame-backed large-object registry, the per-class slab cache front end with aggregate statistics, and the error taxonomy, behind one no_std surface.
// CEP:WHY: Wires the design.md 4.3 kernel-heap components that exist at this increment behind a single verified unit with a single error type, so kernel callers depend on one checked allocation boundary instead of per-caller ad-hoc object pools.
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-103
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One slab instance per backing store and metadata slice at a time; enforced by the borrow checker through the exclusive mutable borrows. Handles are opaque u64 values; holders cannot inspect slot internals beyond the API.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-heap; cargo kani -p civ-heap (harnesses registered in verification/proof-registry.json); registry entries MEM-a41..MEM-a55, MEM-a100..MEM-a117, MEM-b34..MEM-b39 with the b34h walker, and the wave matrices MEM-c22..MEM-c38.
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
//! 2. Size-class allocator: [`SizeClassTable`] plus [`CacheFrontEnd`], the
//!    per-class front end that owns one [`Slab`] per class (all nine
//!    classes, 8..=2048 bytes, are slab-backed since the object-size range
//!    matches the class range), routes alloc and free by size class, and
//!    aggregates live, free, capacity, and fragmentation statistics with
//!    checked arithmetic (ticket CEP-106).
//! 3. Large-object allocator: [`LargeObjectRegistry`], the frame-backed
//!    path for requests above [`SizeClassTable::MAX_CLASS_SIZE`] (ticket
//!    CEP-104); requests below the threshold are typed refusals so
//!    classable requests never consume whole frames.
//! 4. Per-CPU caches: deferred beyond this increment (ticket CEP-103);
//!    the slab is single-owner and defines no ordering contract.
//! 5. Object constructors and destructors: the fn-pointer hooks
//!    ([`Slab::alloc_with_init`], [`Slab::free_with_finalize`]) remain the
//!    port boundary, and [`TypedSlab`] with the [`SlotInit`] and
//!    [`SlotFinalize`] traits is the typed registration surface with a
//!    compile-time footprint check and type-tag stamped slots, so
//!    wrong-type finalization is a typed refusal (ticket CEP-105).
//! 6. Allocation metadata: [`SlotMeta`] (generation plus occupancy per
//!    slot) in the caller-provided metadata slice, and [`LargeRegion`]
//!    (first frame, run length, generation, occupancy) in the
//!    large-object registry's caller-provided region slice.
//! 7. Lifetime validation: the generational check in every handle
//!    validation ([`Slab::free`], [`Slab::slot_mut`],
//!    [`LargeObjectRegistry::free`], [`LargeObjectRegistry::region_mut`]).
//! 8. Memory statistics: [`Slab::live_count`], [`Slab::free_count`],
//!    [`Slab::capacity`], and the independent [`Slab::live_popcount`]
//!    witness; the cross-slab aggregate is [`CacheFrontEnd::stats`] with
//!    the per-class [`CacheFrontEnd::class_stats`] drill-down and the
//!    fragmented-free metric (ticket CEP-106); the large-object
//!    registry's frame accounting and external-fragmentation metric are
//!    [`LargeObjectRegistry::live_frames`], [`free_frames`], and
//!    `fragmentation_frames` (ticket CEP-104).
//!
//! # Invariants
//!
//! 1. Backing and metadata lengths equal the configuration exactly:
//!    `backing.len() == object_size * capacity` and
//!    `meta.len() == capacity`, validated at construction and invariant
//!    thereafter; the large-object arena is an exact frame multiple and
//!    the front-end arena is the exact sum of the per-class regions.
//! 2. Accounting: `live_count + free_count == capacity` at every
//!    observable program point, and `live_count == live_popcount()`
//!    (the counter and the metadata scan agree; disagreement is
//!    detectable corruption, not silent failure); the front-end
//!    aggregate and the large-object frame sums conserve the same way.
//! 3. Free-list integrity: the intrusive list starting at the slab's
//!    free head covers exactly the unallocated slots, each exactly
//!    once, and every link is either the end sentinel or an in-range
//!    slot index; the large-object registry's frame runs are disjoint,
//!    cover every frame exactly once, and no two free runs are
//!    adjacent (coalescing on free).
//! 4. Ownership: a slot is either free (on the list) or owned by exactly
//!    one live handle; freeing a non-live slot is refused with
//!    [`HeapError::SlotNotLive`] and leaves state unchanged.
//! 5. Lifetime: freeing advances the slot's generation, so every
//!    outstanding handle for the freed epoch fails validation.
//!    Residual: after 2^32 frees of one slot the u32 generation wraps,
//!    so a pre-wrap handle can alias the slot (recorded in
//!    security/threat_model.md TM-3, mirroring the capability table;
//!    not silently assumed).
//! 6. Typed slots: a live slot's type stamp is the allocating type's
//!    tag or the null marker (untyped path); wrong-type finalization is
//!    a typed refusal ([`HeapError::TypeMismatch`]) with no state
//!    change; distinct types with colliding 64-bit type-name digests
//!    are the documented tag-aliasing residual (astronomically
//!    unlikely, with the null-digest collision refused rather than
//!    assumed absent).
//! 7. No panic on any input: all arithmetic is checked or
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
//! residual of the off mode. Both modes apply identically to the
//! large-object registry's frame runs.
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
pub mod cache;
pub mod cache_stats;
pub mod classes;
pub mod config;
pub mod error;
pub mod large_object;
pub mod large_object_alloc;
pub mod large_object_stats;
pub mod slab;
pub mod typed;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_cache;
#[cfg(kani)]
mod proofs_classes;
#[cfg(kani)]
mod proofs_integrity;
#[cfg(kani)]
mod proofs_large;
#[cfg(kani)]
mod proofs_typed;

pub use bytes::SlotBytes;
pub use cache::{CacheFrontEnd, HeapTicket};
pub use cache_stats::{CacheStats, ClassStats};
pub use classes::SizeClassTable;
pub use config::SlabConfig;
pub use error::HeapError;
pub use large_object::{LargeHandle, LargeObjectRegistry, LargeRegion, LARGE_FRAME_SIZE};
pub use slab::{Slab, SlotFinalizeFn, SlotHandle, SlotInitFn, SlotMeta, POISON_BYTE};
pub use typed::{slot_type_tag, SlotFinalize, SlotInit, TypedSlab, SLOT_TAG_NONE};
