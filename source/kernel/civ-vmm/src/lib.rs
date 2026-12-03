// CEP:FILE: source/kernel/civ-vmm/src/lib.rs
// CEP:WHAT: Crate root for the CIV virtual memory manager (design.md 4.2): an x86-64 paging model over a caller-provided table arena at both level counts (4-level 48-bit and LA57 5-level 57-bit), with entry codec, mapping flags, canonical-address decomposition at both widths, the paging-mode value, table arena, the shared walk engine, address-space operations at 4 KiB, 2 MiB, and 1 GiB granularity, huge-page split and coalesce, and a deferred TLB-invalidation ring.
// CEP:WHY: design.md 4.2 requires the address-space object, page-table allocator, page mapper, unmapper, permission manager, TLB invalidation model, and huge-page leaf management behind one no_std surface so the kernel's mapping boundary depends on a single proof-backed unit; design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation) are the invariants this crate is built to discharge, and every operation is transactional so a failed call can never leave a half-built hierarchy.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every public operation returns a typed VmmError instead of panicking; failed operations leave all reachable state unchanged (rolls back freshly allocated tables, aborts before mutation when the invalidation ring is full, releases the split's table back to the free list byte-identically); no allocation, no I/O, no globals.
// CEP:ASSUMES: x86-64 paging at either level count: 4-level with 48-bit canonical addresses (the historical default) and LA57 5-level with 57-bit canonical addresses and a PML5 at bits 48..=56 (ticket CEP-99; the CR4.LA57 register read is port scope, kernel-core, and the mode arrives as a constructor-validated parameter); 52-bit physical addresses; NXE is enabled so bit 63 is a permission bit, not reserved; the arena backing is a whole number of 512-entry tables owned exclusively by one arena (borrow-enforced); the model performs no real memory access, no CR3 load, and no MMU programming: entries are u64 values in a slice, encoded exactly as the hardware consumes them, so a hardware page-table walker over the same backing bytes would walk the same hierarchy.
// CEP:COST: map and unmap are O(index_count) table walks with O(512) zeroing or occupancy scans per freed, released, or folded table; protect and query are O(index_count) walks; split and coalesce add one O(512) pass over the affected table; arena construction is O(backing words); all operations allocation-free.
// CEP:EVIDENCE: cargo test -p civ-vmm; Kani harnesses in src/proofs.rs, src/proofs_space.rs, src/proofs_levels.rs, and src/proofs_huge.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the mapping boundary of the memory authority model (design.md 4.2, 4.5, 9.2; threat model TM-2): every va, pa, flag set, and table index is untrusted input validated before any mutation, and physical addresses inside the page-table pool are refused so control structures cannot be aliased as data pages.
//! CIV virtual memory manager.
//!
//! A model of x86-64 paging over a caller-provided table arena, at either
//! level count. The arena is a `&mut [u64]` of whole 512-entry tables;
//! table `i` of the arena models physical frame `i`, so its entries sit at
//! physical addresses `[i * 4096, (i + 1) * 4096)`. Table 0 is reserved as
//! the root. An [`AddressSpace`] walks the mode's levels exactly as the
//! hardware does: PML4 to PDPT to PD to PT in the default 4-level mode,
//! or PML5 to PML4 to PDPT to PD to PT when constructed with
//! [`PageLevels::Five`] (the LA57 stand-in). The crate performs no real
//! memory access: entries are u64 values in a slice, encoded with the
//! same bit layout the MMU consumes on real hardware.
//!
//! # Invariants
//!
//! 1. No invalid page-table entry: every entry this crate writes decodes
//!    successfully; a walk that encounters an entry it cannot decode, or a
//!    structurally impossible entry (a PS bit outside the PDPT or PD
//!    levels), stops and classifies it with a typed error instead of
//!    descending through it.
//! 2. Transactionality: every mutating operation either completes or
//!    returns a typed error with all reachable state unchanged. Double-map
//!    and overlap refusals happen before any allocation or write; arena
//!    exhaustion mid-walk rolls back every table the walk allocated; the
//!    split's TlbFull abort returns its freshly allocated table to the
//!    free list byte-identically.
//! 3. Arena accounting: allocated tables plus free tables equal the total
//!    at all times; freeing an empty intermediate returns it to the free
//!    list; released tables are zeroed, so no stale mapping can survive a
//!    table release.
//! 4. No stale mapping without a queued invalidation: every completed
//!    unmap, protect, split, or coalesce enqueues exactly one TLB event
//!    for the affected virtual address before mutating the entry; if the
//!    ring is full the operation aborts with a typed error and mutates
//!    nothing (fail-closed choice).
//! 5. Fail closed: untrusted virtual addresses, physical addresses, flag
//!    sets, and table indices are validated before mutation; all
//!    arithmetic is checked or provably bounded; no input panics.
//! 6. Pool exclusion: a data-page physical address inside the arena's
//!    page-table pool span is refused, so page-table frames cannot be
//!    mapped as data pages and control structures cannot be aliased.
//! 7. Per-mode canonicality: a 4-level space refuses 48-bit-noncanonical
//!    addresses (typed [`VmmError::NonCanonical`], which includes the
//!    57-bit-canonical-only class); a 5-level space refuses
//!    57-bit-noncanonical addresses (typed [`VmmError::NonCanonical57`])
//!    and accepts the full 57-bit canonical range.
//! 8. Split and coalesce neutrality: a split replaces one leaf with 512
//!    children of the same cumulative translation and permissions; a
//!    coalesce fires only on an exactly uniform, contiguous, aligned
//!    512-mapping range, so neither operation grants or hides any
//!    reachability the range did not already have.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 4.2 surfaces: the address-space object, the
//! page-table allocator (the arena), the page-table builder (walk with
//! allocation and rollback), the page mapper and unmapper at 4 KiB, 2
//! MiB, and 1 GiB granularity, the permission manager (`protect` over
//! all three leaf classes), 2 MiB and 1 GiB huge-page leaves (ticket
//! CEP-102), huge-page demotion and promotion (`split_leaf_2m`,
//! `split_leaf_1g`, `coalesce_pages_2m`, and `coalesce_pages_1g`,
//! ticket CEP-100), LA57
//! 5-level paging with 57-bit canonicality and the PML5 walk (ticket
//! CEP-99, with the CR4.LA57 register read itself as port scope), and
//! the deferred TLB invalidation and shootdown-coordination model (the
//! pending-event ring with generation counter). UNDEFINED at this
//! increment, declared here rather than silently assumed: the CR4.LA57
//! and CR3 register interfaces (port scope, kernel-core), the
//! page-fault dispatcher, demand paging, copy-on-write, shared and guard
//! mappings, the kernel and user virtual-address allocators, IOMMU
//! second-level translation (ticket CEP-101), real multiprocessor
//! shootdown IPIs and the real INVLPG/flush instructions behind the
//! queued events, any locking or concurrency contract, and physical
//! memory hotplug. The TLB ring models the ordering and accounting
//! obligation of design.md 4.2 TLB invalidation; the hardware
//! interaction itself is deferred to the kernel-core increment.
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
pub mod huge;
pub mod large;
pub mod levels;
pub mod space;
pub mod tlb;
mod walk;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_huge;
#[cfg(kani)]
mod proofs_huge_txn;
#[cfg(kani)]
mod proofs_levels;
#[cfg(kani)]
mod proofs_space;

pub use addr::{is_canonical, is_canonical_57, VaIndex};
pub use arena::{PageTableArena, ROOT_TABLE_INDEX};
pub use entry::{decode, encode, encode_1g_leaf};
pub use error::VmmError;
pub use flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
pub use levels::{PageLevels, CR4_LA57_BIT, CR4_PAE_BIT};
pub use space::AddressSpace;
pub use tlb::{TlbEvent, TlbEventKind, TlbRing, RING_CAPACITY};
