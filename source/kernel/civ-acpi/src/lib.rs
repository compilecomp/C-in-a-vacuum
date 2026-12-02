// CEP:FILE: source/kernel/civ-acpi/src/lib.rs
// CEP:WHAT: Crate root for the CIV ACPI table validation model (design.md 1.2 motherboard and platform controller: ACPI parser, ACPI table validator; design.md 2.1 firmware interfaces: every firmware-provided structure MUST be validated before use): module wiring for the checksum kernel, the little-endian field codecs, the shared SDT header validator, the RSDP root validator, the XSDT/RSDT directory parser, the MADT walk, the FADT minimal-field validator, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the whole fail-closed ACPI validation surface behind one no_std unit with typed failures so the boot integration validates every firmware table through one proof-backed chokepoint, and records the firmware-service boundary (design.md 2.1; the UEFI GetTable/FindTable port and physical-memory mapping of firmware tables are ticket CEP-126) at the crate boundary instead of leaving table acquisition implicit.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own (each module's failure contract is in its header).
// CEP:ASSUMES: The model runs over caller-provided table bytes: the crate holds no firmware service handle, no physical-memory mapping, and no register access; every slice begins at the structure's first byte and its length is the mapped region's length; output capacity is always caller-provided backing; the checksum is an integrity mechanism, not authenticity, and a hostile author can craft summing-zero tables, which the structural validation layers above it exist to constrain.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-acpi; cargo kani -p civ-acpi per harness (logs will be recorded at integration); entries in fragments/proofs.json.
// CEP:SECURITY: The crate's entire purpose is the design.md 2.1 validate-before-use mandate against threat model TM-1 (malicious or buggy firmware input): ACPI tables are untrusted firmware data, every public parser is total and fail-closed, and no decoded value is returned unvalidated (design.md CIV-REQ-001, CIV-REQ-002).
//! CIV ACPI table validation (design.md 1.2, 2.1).
//!
//! A firmware-free model of the kernel's ACPI validation path. The
//! caller supplies the table bytes (RSDP image, XSDT or RSDT directory,
//! MADT, FADT); the crate validates each structure fail closed and
//! returns typed decoded values or a typed rejection. The real UEFI
//! `GetTable`/`FindTable` firmware service and the physical-memory
//! mapping of the table regions are a documented integration point, not
//! code in this crate (ticket CEP-126).
//!
//! # Validation pipeline
//!
//! The kernel's ACPI graph is a chain: the RSDP points at a table
//! directory (XSDT or RSDT), the directory lists every other table, and
//! the kernel fetches and validates each one before use. This crate
//! models exactly that chain, one module per level:
//!
//! * [`checksum`]: the wrapping byte sum that every structure's
//!   integrity reduces to.
//! * [`rsdp`]: the root pointer: signature, revision dispatch (ACPI 1.0
//!   versus 2.0-or-later), the revision-dependent checksum window, and
//!   the directory addresses.
//! * [`tabledir`]: the XSDT/RSDT header, the exact whole-multiple entry
//!   arithmetic, and the nonzero address list.
//! * [`madt`]: the fixed fields plus the bounded interrupt-structure
//!   walk (Processor Local APIC, I/O APIC with word-alignment
//!   validation, Interrupt Source Override; unknown types skipped).
//! * [`fadt`]: the kernel's minimal field set (SCI interrupt, the PM
//!   event-block bases, the reset-register presence flags), each
//!   bounds-checked against the declared length.
//! * [`header`]: the shared 36-byte SDT header validation all four
//!   table families pass through first.
//!
//! # Fail-closed policy
//!
//! Every fallible operation returns a typed [`AcpiError`]; there is no
//! panic path in the crate and no default value is ever fabricated for
//! a field that failed to read. Validation ordering is fixed and
//! documented per parser (for the shared header: slice length,
//! signature, declared length below minimum, declared length beyond the
//! slice, revision, checksum), so a malformed table fails at its first
//! defect and a caller can observe which one. The MADT walk is bounded:
//! every step consumes at least the two-byte entry header, so the walk
//! terminates in at most half the entry area in steps, and the walk
//! ends exactly at the declared table end or fails with
//! [`AcpiError::EntryOverrun`].
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented surfaces: RSDP validation with revision dispatch,
//! XSDT/RSDT directory parsing with exact counts, MADT fixed fields and
//! the interrupt-structure walk for the three consumed entry types, FADT
//! minimal fields, and the shared header and checksum machinery. The
//! UNDEFINED-at-this-increment surfaces are declared rather than
//! silently assumed: the UEFI firmware service and table mapping
//! (ticket CEP-126), the interrupt-routing consumption that turns
//! decoded MADT entries into vector allocations (ticket CEP-127), the
//! remaining table coverage (HPET, MCFG, SRAT/NUMA topology; ticket
//! CEP-128), the RSDP legacy-checksum validation in the 2.0-or-later
//! path (ticket CEP-126), and the FADT reset-register layout beyond its
//! presence flags (ticket CEP-128).
//!
//! # Concurrency
//!
//! The crate is stateless: every parser is a function over borrowed
//! slices with no shared mutable state, so the borrow checker alone
//! defines the concurrency contract. Decoded values (`Rsdp`,
//! `TableDirectory`, `MadtEntry`, `Fadt`) are plain copyable data whose
//! ownership passes to the caller.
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

pub mod checksum;
pub mod codec;
pub mod error;
pub mod fadt;
pub mod header;
pub mod madt;
pub mod rsdp;
pub mod tabledir;

#[cfg(kani)]
mod proofs;

pub use error::AcpiError;
pub use fadt::Fadt;
pub use madt::{Madt, MadtEntry};
pub use rsdp::Rsdp;
pub use tabledir::{TableDirKind, TableDirectory};
