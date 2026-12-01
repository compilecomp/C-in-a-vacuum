// CEP:FILE: source/kernel/civ-vmm/src/lib.rs
// CEP:WHAT: Crate root for the CIV virtual memory manager (design.md 4.2): an x86-64 4-level paging model over a caller-provided table arena, with entry codec, mapping flags, canonical-address decomposition, table arena, address-space operations, and a deferred TLB-invalidation ring.
// CEP:WHY: design.md 4.2 requires the address-space object, page-table allocator, page mapper, unmapper, permission manager, TLB invalidation model, and huge-page leaf support behind one no_std surface so the kernel's mapping boundary depends on a single proof-backed unit; design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation) are the invariants this crate is built to discharge, and every operation is transactional so a failed call can never leave a half-built hierarchy.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every public operation returns a typed VmmError instead of panicking; failed operations leave all reachable state unchanged (rolls back freshly allocated tables, aborts before mutation when the invalidation ring is full); no allocation, no I/O, no globals.
// CEP:ASSUMES: x86-64 4-level paging with 48-bit canonical addresses and 52-bit physical addresses (LA57 5-level paging is out of scope, ticket CEP-99); NXE is enabled so bit 63 is a permission bit, not reserved; the arena backing is a whole number of 512-entry tables owned exclusively by one arena (borrow-enforced); the model performs no real memory access, no CR3 load, and no MMU programming: entries are u64 values in a slice, encoded exactly as the hardware consumes them, so a hardware page-table walker over the same backing bytes would walk the same hierarchy.
// CEP:COST: map and unmap are O(4) table walks with O(512) zeroing or occupancy scans per freed or released table; protect and query are O(4) walks; arena construction is O(backing words); all operations allocation-free.
// CEP:EVIDENCE: cargo test -p civ-vmm; Kani harnesses in src/proofs.rs and src/proofs_space.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the mapping boundary of the memory authority model (design.md 4.2, 4.5, 9.2; threat model TM-2): every va, pa, flag set, and table index is untrusted input validated before any mutation, and physical addresses inside the page-table pool are refused so control structures cannot be aliased as data pages.
//! CIV virtual memory manager.
//!
//! A model of x86-64 4-level paging over a caller-provided table arena. The
//! arena is a `&mut [u64]` of whole 512-entry tables; table `i` of the arena
//! models physical frame `i`, so its entries sit at physical addresses
//! `[i * 4096, (i + 1) * 4096)`. Table 0 is reserved as the root PML4. An
//! [`AddressSpace`] walks PML4 to PDPT to PD to PT exactly as the hardware
//! does, allocating intermediate tables from the arena on demand and rolling
//! them back when an operation fails. The crate performs no real memory
//! access: entries are u64 values in a slice, encoded with the same bit
//! layout the MMU consumes on real hardware.
//!
//! # Invariants
//!
//! 1. No invalid page-table entry: every entry this crate writes decodes
//!    successfully; a walk that encounters an entry it cannot decode, or a
//!    structurally impossible entry (a PS bit outside the PD level), stops and
//!    classifies it with a typed error instead of descending through it.
//! 2. Transactionality: every mutating operation either completes or returns
//!    a typed error with all reachable state unchanged. Double-map and
//!    overlap refusals happen before any allocation or write; arena
//!    exhaustion mid-walk rolls back every table the walk allocated.
//! 3. Arena accounting: allocated tables plus free tables equal the total at
//!    all times; freeing an empty intermediate returns it to the free list;
//!    released tables are zeroed, so no stale mapping can survive a table
//!    release.
//! 4. No stale mapping without a queued invalidation: every completed unmap
//!    or protect enqueues exactly one TLB event for the affected virtual
//!    address before mutating the entry; if the ring is full the operation
//!    aborts with a typed error and mutates nothing (fail-closed choice).
//! 5. Fail closed: untrusted virtual addresses, physical addresses, flag
//!    sets, and table indices are validated before mutation; all arithmetic
//!    is checked or provably bounded; no input panics.
//! 6. Pool exclusion: a data-page physical address inside the arena's
//!    page-table pool span is refused, so page-table frames cannot be mapped
//!    as data pages and control structures cannot be aliased.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 4.2 surfaces: the address-space object, the
//! page-table allocator (the arena), the page-table builder (walk with
//! allocation and rollback), the page mapper and unmapper at 4 KiB and
//! 2 MiB granularity, the permission manager (`protect`), 2 MiB huge-page
//! leaves, and the deferred TLB invalidation and shootdown-coordination
//! model (the pending-event ring with generation counter). UNDEFINED at
//! this increment, declared here rather than silently assumed: the
//! page-fault dispatcher, demand paging, copy-on-write, shared and guard
//! mappings, the kernel and user virtual-address allocators, 1 GiB leaves
//! (ticket CEP-102), huge-page demotion and promotion (ticket CEP-100), LA57
//! 5-level paging
//! (ticket CEP-101 scope is IOMMU; LA57 is CEP-99), IOMMU second-level
//! translation (ticket CEP-101), real multiprocessor shootdown IPIs, any
//! locking or concurrency contract, and every real-hardware register
//! interface (CR3 load, EFER.NXE programming). The TLB ring models the
//! ordering and accounting obligation of design.md 4.2 TLB invalidation;
//! the hardware interaction itself is deferred to the kernel-core
//! increment.
//!
//! # Concurrency
//!
//! An address space is single-owner and not `Sync`/`Send` beyond the
//! backing store's autotraits; the multiprocessor shootdown ordering
//! contract is UNDEFINED at this increment and the ring only models the
//! single-CPU queue discipline.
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

pub mod addr;
pub mod arena;
pub mod entry;
pub mod error;
pub mod flags;
pub mod large;
pub mod space;
pub mod tlb;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_space;

pub use addr::{is_canonical, VaIndex};
pub use arena::{PageTableArena, ROOT_TABLE_INDEX};
pub use entry::{decode, encode};
pub use error::VmmError;
pub use flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
pub use space::AddressSpace;
pub use tlb::{TlbEvent, TlbEventKind, TlbRing, RING_CAPACITY};
