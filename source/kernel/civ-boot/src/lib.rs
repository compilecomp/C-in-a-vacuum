// CEP:FILE: source/kernel/civ-boot/src/lib.rs
// CEP:WHAT: Crate root for the CIV bootloader model (design.md 2.2 bootloader, 2.3 kernel initialization, 13.3 binary verification): module wiring for the ELF64 image model, the transactional segment loader, the relocation processor, the page-plan builder, the boot-info handoff, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the boot pipeline's validation and planning stages behind one no_std surface so kernel initialization depends on a single proof-backed unit with typed failures, and records the hardware boundary (the UEFI firmware port, the page-table writer, and Secure Boot verification) at the crate boundary (design.md 2.1, 2.2, 2.3; tickets CEP-123, CEP-124, CEP-125).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-123
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own (every fallible operation lives in a module behind a typed BootError).
// CEP:ASSUMES: One borrowed image, destination, intent list, and region list at a time, enforced by the borrow checker through the caller-provided slices; the crate holds no firmware service, no page-table memory, and no storage: every input arrives as a caller slice and the hardware ports are tickets CEP-123, CEP-124, and CEP-125.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-boot; cargo kani -p civ-boot (per-harness logs at integration in verification/evidence/kani/); entries in the proof registry.
// CEP:SECURITY: The crate is the boot trust boundary model (design.md 2.2, CIV-REQ-012): every public API treats image bytes, firmware regions, and caller arguments as untrusted (threat model TM-1 device and firmware input, TM-2 malicious caller) and fails closed.
//! CIV bootloader model (design.md 2.2, 2.3, 13.3).
//!
//! A hardware-free model of the bootloader's load path. It validates
//! and loads a kernel ELF64 image into a caller-provided memory
//! model, processes relocations, and produces the initial
//! page-table mapping plan and the boot-info handoff structure. No
//! UEFI call is made, no page table is written, and no hardware
//! register is touched: the model operates on caller slices, and the
//! real firmware port, page-table writer, and signature verification
//! are documented integration tickets (CEP-123, CEP-124, CEP-125),
//! not code in this crate.
//!
//! # Pipeline and the trust boundary
//!
//! The public surface mirrors design.md 2.2's load pipeline:
//!
//! 1. `ElfImage::new` validates the ELF64 header (magic, ELF64
//!    class, little-endian byte order, ET_EXEC type, EM_X86_64
//!    machine, nonzero entry, contained program-header table) and
//!    every program header (PT_LOAD or PT_NULL only, file size
//!    within memory size, file extent inside the image, canonical
//!    page-aligned virtual address). The image bytes are
//!    firmware-delivered untrusted input (threat model TM-1);
//!    nothing behind this constructor re-reads raw header fields.
//! 2. `load_segments` places every PT_LOAD segment into the
//!    caller's destination buffer transactionally: the whole table
//!    is validated against the destination window (fit and pairwise
//!    non-overlap) before any byte moves, then each segment's file
//!    bytes are copied and its memory tail is zeroed.
//! 3. `apply_relocations` patches R_X86_64_RELATIVE slots
//!    transactionally: every entry is proven aligned and inside the
//!    loaded image and the destination buffer before any write,
//!    then each slot receives the wrapping sum of the load delta
//!    and the entry addend.
//! 4. `PagePlan::build` validates the initial mapping intents
//!    (fully canonical ranges, page-aligned vaddr, length, and phys,
//!    no pairwise overlap, no mapping both writable and executable
//!    per design.md 13.3's W^X discipline) into the plan structure
//!    the ticketed real page-table writer consumes (CEP-124).
//! 5. `BootInfo::new` validates the firmware memory map (non-empty,
//!    no base-plus-length overflow, only classified kind tags, no
//!    two usable regions overlapping) and the entry point into the
//!    handoff structure kernel initialization consumes.
//!
//! # Transactionality
//!
//! Both mutating stages (`load_segments`, `apply_relocations`) are
//! all-or-nothing per call: the validation pass for the whole batch
//! completes before the first write, so an error return leaves the
//! destination byte-identical to the caller's input. The Kani
//! harnesses `proof_segment_load_transactional` and
//! `proof_relocation_batch_transactional` discharge this over
//! bounded symbolic inputs (destination untouched on any error,
//! exact copy, zero-fill, and wrapping-write content on success).
//!
//! # Address discipline
//!
//! One canonicality predicate (`is_canonical`, 48-bit form) and one
//! page constant (`PAGE_SIZE`) govern every address check in the
//! crate: ELF segment addresses, mapping intents, and mapping range
//! ends all pass the same architectural definition, and the page
//! plan additionally rejects any mapping that is simultaneously
//! writable and executable (design.md 13.3 W^X verifier; CIV-REQ-003
//! authority boundaries).
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `BootError`; the set is
//! closed and every variant is reachable and pinned by the
//! adversarial test matrix. No code path panics: every field read is
//! bounds-checked, every size computation uses checked, guarded, or
//! wrapping arithmetic, and every slice index is formed only after
//! the validation pass proved it in range. The Kani harness
//! `proof_elf_header_validation_total` proves header parse totality
//! (no panic, accept exactly when every identity condition holds)
//! over a fully symbolic header.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 2.2 surfaces: the ELF header validator,
//! the ELF segment validator, the ELF segment loader, the
//! relocation processor, the initial page-table builder's plan
//! contract, and the boot information structure with the memory-map
//! handoff. UNDEFINED at this increment, declared here rather than
//! silently assumed: the UEFI entry point and boot services (the
//! image bytes, the firmware memory map, and the destination window
//! arrive from the firmware port, ticket CEP-123), the real
//! page-table writer and CR3 handoff (this crate produces the plan
//! only, ticket CEP-124), Secure Boot signature verification of the
//! kernel image (validation here is structural, ticket CEP-125),
//! the initial stack builder (the `LoadedImage::top` accessor is the
//! extent contract it consumes), entropy initialization (design.md
//! 2.2; the civ-rng integration), CPU feature discovery, recovery
//! selection (design.md 2.2 boot error handler's recovery half),
//! section-level (SHT) validation and symbol verification (design.md
//! 13.3's symbol and ABI verifiers), and the dynamic-relocation
//! kinds beyond R_X86_64_RELATIVE.
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future
//! dependencies: the UEFI firmware port of ticket CEP-123 (it calls
//! `ElfImage::new` with the loaded kernel image, `BootInfo::new`
//! with the firmware memory map, and `load_segments` with the
//! firmware-provided destination window), the page-table writer of
//! ticket CEP-124 (it consumes `PagePlan` and the `LoadedImage`
//! entry and top), and the Secure Boot verifier of ticket CEP-125
//! (it gates the load call itself). Depended on by: kernel
//! initialization (design.md 2.3 consumes `BootInfo`, the entry
//! point, and the mapping plan) and the physical memory manager
//! (civ-pmm consumes the validated usable regions).
//!
//! # Concurrency
//!
//! The crate is single-threaded by construction: every structure
//! borrows caller slices, and the borrow checker serializes the
//! mutable destination across the load and relocation stages. No
//! interior mutability, no locks, no atomic operations; the boot
//! path runs on one CPU before the scheduler exists (design.md
//! 2.3). Each public function's effect is atomic with its call:
//! no intermediate observable states, and failures mutate nothing.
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

pub mod boot_info;
pub mod elf;
pub mod error;
pub mod page_build;
pub mod relocate;
pub mod segment;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_boot_info;
#[cfg(kani)]
mod proofs_page_plan;
#[cfg(kani)]
mod proofs_relocation;
#[cfg(kani)]
mod proofs_segment;

pub use boot_info::{BootInfo, RawRegion, RegionKind};
pub use elf::ElfHeader;
pub use elf::ElfImage;
pub use error::BootError;
pub use page_build::{is_canonical, MapIntent, MapPerms, PagePlan, PAGE_SIZE};
pub use relocate::{apply_relocations, RelocEntry, RELOC_SLOT};
pub use segment::{load_segments, LoadSegment, LoadedImage};
