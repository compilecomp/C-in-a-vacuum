// CEP:FILE: source/kernel/civ-vmm/src/lib.rs
// CEP:WHAT: Crate root for the CIV virtual memory manager (design.md 4.2): an x86-64 paging model over a caller-provided table arena at both level counts (4-level 48-bit and LA57 5-level 57-bit), with entry codec, mapping flags, canonical-address decomposition at both widths, the paging-mode value, table arena, the shared walk engine, address-space operations at 4 KiB, 2 MiB, and 1 GiB granularity, huge-page split and coalesce, a deferred TLB-invalidation ring, and the IOMMU second-level surface (ticket CEP-101): device-facing address spaces over the same arena, DMA window grants, and the device invalidation ring.
// CEP:WHY: design.md 4.2 requires the address-space object, page-table allocator, page mapper, unmapper, permission manager, TLB invalidation model, and huge-page leaf management behind one no_std surface so the kernel's mapping boundary depends on a single proof-backed unit; design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation, and the no-unauthorized-DMA-access obligation of the rev 1.1 4.5 memory-correctness list) are the invariants this crate is built to discharge, every operation is transactional so a failed call can never leave a half-built hierarchy, and the device-facing surface (design.md 5.4) reuses the same arena, codec, and walk discipline so the CPU and device translation authorities cannot drift apart.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every public operation returns a typed VmmError instead of panicking; failed operations leave all reachable state unchanged (rolls back freshly allocated tables, aborts before mutation when the invalidation ring is full, releases the split's table back to the free list byte-identically, and on the device surface refuses grants, unmappings, and revocations before any mutation or registry change); no allocation, no I/O, no globals.
// CEP:ASSUMES: x86-64 paging at either level count: 4-level with 48-bit canonical addresses (the historical default) and LA57 5-level with 57-bit canonical addresses and a PML5 at bits 48..=56 (ticket CEP-99; the CR4.LA57 register read is port scope, kernel-core, and the mode arrives as a constructor-validated parameter); the IOMMU second-level surface is 4-level only in this model (ticket CEP-101; the LA57 5-level second-level walk is that ticket's recorded follow-up); 52-bit physical addresses; NXE is enabled so bit 63 is a permission bit, not reserved; the arena backing is a whole number of 512-entry tables owned exclusively by one arena (borrow-enforced); the MapFlags user bit reads as "device may access" on the device surface, where every device-minted leaf carries it; the model performs no real memory access, no CR3 load, no MMU or IOMMU register programming: entries are u64 values in a slice, encoded exactly as the hardware consumes them, so a hardware page-table walker over the same backing bytes would walk the same hierarchy.
// CEP:COST: map and unmap are O(index_count) table walks with O(512) zeroing or occupancy scans per freed, released, or folded table; protect and query are O(index_count) walks; split and coalesce add one O(512) pass over the affected table; arena construction is O(backing words); all operations allocation-free.
// CEP:EVIDENCE: cargo test -p civ-vmm; Kani harnesses in src/proofs.rs, src/proofs_space.rs, src/proofs_levels.rs, src/proofs_huge.rs, src/proofs_huge_txn.rs, src/proofs_iommu.rs, src/proofs_iommu_txn.rs, and src/proofs_iommu_window.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the mapping boundary of the memory authority model (design.md 4.2, 4.5, 5.4, 9.2; threat model TM-2): every va, pa, iova, flag set, permission set, window argument, and table index is untrusted input validated before any mutation, and physical addresses inside the page-table pool are refused so control structures cannot be aliased as data pages or device targets.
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
//! # IOMMU second-level translation
//!
//! A [`DeviceSpace`] is the device-facing twin of an [`AddressSpace`]:
//! the second-level (device) page tables live in the same
//! [`PageTableArena`] model, are encoded by the same [`entry`] codec,
//! and are walked by the same engine discipline (ticket CEP-101;
//! design.md 4.5 no unauthorized DMA access, design.md 5.4 the explicit
//! DMA mapping subsystem). 4-level paging is the only IOMMU mode in
//! this model. Device pages are mapped 4 KiB at a time with
//! [`DeviceSpace::map_iova`] and unmapped with
//! [`DeviceSpace::unmap_iova`], each unmapping queueing exactly one
//! `DmaUnmapped` event on the device ring ([`IotlbRing`]) before any
//! mutation. An explicit bounded DMA window grant
//! ([`DeviceSpace::map_dma_window`]) records a device-to-physical
//! identity range with read and (optionally) write permissions;
//! revocation ([`DeviceSpace::unmap_dma_window`]) queues one
//! `DmaWindowRevoked` event before the registry changes.
//! [`DeviceSpace::translate`] is the fail-closed enforcement point: a
//! device address outside every grant answers [`VmmError::NotMapped`],
//! and no page-table pool frame can appear as a translation target.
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
//! 9. Device fail-closed translation: a device address outside every
//!    granted mapping (a second-level leaf or a DMA window) answers
//!    `NotMapped` from `translate` and `None` from the total query; a
//!    structurally non-device leaf (a coarse leaf, a user-clear entry,
//!    or a pool-frame target, none of which the minting paths can
//!    produce) is classified `InvalidEntry` instead of translated.
//! 10. Device invalidation accounting: every completed `unmap_iova` or
//!     window revocation queues exactly one event on the device ring
//!     before any mutation; a full device ring aborts with `IotlbFull`
//!     and mutates nothing; grants queue nothing.
//! 11. Grant exclusivity: a DMA window never overlaps another window or
//!     an existing device page mapping, and a device page never maps
//!     inside a granted window, so every device address has at most one
//!     grant source and translation is never ambiguous.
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
//! CEP-99, with the CR4.LA57 register read itself as port scope), the
//! deferred TLB invalidation and shootdown-coordination model (the
//! pending-event ring with generation counter), and the IOMMU
//! second-level translation surface of design.md 5.4 over the same arena
//! model (the device-facing address space, the 4 KiB device pages, the
//! DMA window grants, the device invalidation ring, and the fail-closed
//! translate, ticket CEP-101). UNDEFINED at this
//! increment, declared here rather than silently assumed: the CR4.LA57
//! and CR3 register interfaces (port scope, kernel-core), the real VT-d
//! hardware programming (context tables, the command and invalidation
//! queues, fault-handling registers, and interrupt remapping: port
//! scope, kernel-core), 2 MiB device pages inside the IOMMU (a
//! documented follow-up of ticket CEP-101), arbitrary
//! IOVA-to-physical window remapping (the first increment grants
//! identity windows), multiple device spaces over one shared table
//! allocator, device isolation groups and per-device domains, in-flight
//! DMA tracking and completion (the design.md 5.4.3 lifetime rules),
//! the
//! page-fault dispatcher, demand paging, copy-on-write, shared and guard
//! mappings, the kernel and user virtual-address allocators, real
//! multiprocessor
//! shootdown IPIs and the real INVLPG/flush instructions behind the
//! queued events, any locking or concurrency contract, and physical
//! memory hotplug. The TLB and device rings model the ordering and
//! accounting obligations of design.md 4.2 TLB invalidation and 5.4.3
//! IOMMU invalidation completion; the hardware
//! interaction itself is deferred to the kernel-core increment.
//!
//! # Concurrency
//!
//! An address space and a device space are single-owner and not
//! `Sync`/`Send` beyond the
//! backing store's autotraits; the multiprocessor shootdown ordering
//! contract is UNDEFINED at this increment and the rings only model the
//! single-CPU and single-device queue disciplines.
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
pub mod dma;
pub mod entry;
pub mod error;
pub mod flags;
pub mod huge;
pub mod iommu;
pub mod iotlb;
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
mod proofs_iommu;
#[cfg(kani)]
mod proofs_iommu_txn;
#[cfg(kani)]
mod proofs_iommu_window;
#[cfg(kani)]
mod proofs_levels;
#[cfg(kani)]
mod proofs_space;

pub use addr::{is_canonical, is_canonical_57, VaIndex};
pub use arena::{PageTableArena, ROOT_TABLE_INDEX};
pub use dma::{DmaPermissions, DmaWindow, MAX_DMA_WINDOWS};
pub use entry::{decode, encode, encode_1g_leaf};
pub use error::VmmError;
pub use flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
pub use iommu::DeviceSpace;
pub use iotlb::{IotlbEvent, IotlbEventKind, IotlbRing, IOTLB_RING_CAPACITY};
pub use levels::{PageLevels, CR4_LA57_BIT, CR4_PAE_BIT};
pub use space::AddressSpace;
pub use tlb::{TlbEvent, TlbEventKind, TlbRing, RING_CAPACITY};
