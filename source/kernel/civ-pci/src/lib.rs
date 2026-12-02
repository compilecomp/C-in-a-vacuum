// CEP:FILE: source/kernel/civ-pci/src/lib.rs
// CEP:WHAT: Crate root for the CIV PCI enumeration and configuration-space model (design.md 1.2 PCI configuration interface, PCI enumeration, PCI resource allocator, PCI bridge management, MSI/MSI-X configuration; 5.1 device registry and driver matching; 5.3 driver implementation rules): module wiring for the config-space model, the BAR decode, the bridge tree validation, the MSI-X placement, the device registry, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the config-space model, the BAR decode, the bridge tree validation, the MSI-X placement, and the driver-facing registry behind one no_std surface so the driver framework depends on a single proof-backed unit with typed failures, and records the hardware boundary (design.md 1.2 PCI configuration interface) at the crate boundary (ticket CEP-129 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-129
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: The crate is a host-testable model: the caller provides every config-space value through the PciConfig read trait (static dispatch, no port I/O in this crate; the ECAM or CF8/CFC port is ticket CEP-129), BAR size read-backs arrive as values (the model writes nothing), and every backing store is caller-owned; zero allocation, no threads.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-pci; cargo kani -p civ-pci (per-harness logs at integration in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the kernel's PCI enumeration and configuration-space authority model (design.md 1.2; CIV-REQ-009); every API treats config-space values, capability pointers, and bus trees as untrusted device input (threat model TM-1) and every caller-supplied address as untrusted (TM-2), failing closed with typed errors.
//! CIV PCI enumeration and configuration-space model (design.md 1.2, 5.1, 5.3).
//!
//! A hardware-free model of the PCI side of the platform: topology
//! discovery and resource decoding with every config-space value
//! treated as untrusted device input. It has five parts: the
//! config-space address and identity model ([`config`]), the BAR
//! decode and sizing model ([`bar`]), the type-1 bridge bus-window and
//! bus-tree validation ([`bridge`]), the MSI-X capability walk and
//! table placement ([`msix`]), and the device registry with
//! deterministic driver matching ([`registry`]). The caller provides
//! config-space reads through the [`PciConfig`] trait; the model
//! performs no port I/O and no MMIO (the real ECAM or CF8/CFC port is
//! ticket CEP-129).
//!
//! # Untrusted-input discipline (TM-1, design.md 5.3)
//!
//! Every value that originates in a device — vendor ids, header
//! types, class codes, BAR values, BAR size read-backs, bus-number
//! triples, capability pointers, MSI-X table registers — is decoded by
//! a total function and validated before it can influence kernel
//! state. Absence is classified exactly (vendor
//! [`ABSENT_VENDOR_ID`] = 0xFFFF), BAR sizes must be nonzero powers of
//! two aligned to their bases inside their decode spaces, bridge bus
//! trees must be contained, disjoint, and acyclic, capability chains
//! are walked with pointer validation and a step bound (a loop is a
//! typed [`PciError::CapLoopDetected`], never a hang), and the registry
//! rejects
//! duplicate addresses and full stores transactionally. The threat
//! model is TM-1 (malicious or buggy device input) with the
//! malicious-caller TM-2 rules on the address arguments.
//!
//! # The read seam
//!
//! [`PciConfig`] is the only place hardware can enter: two read
//! methods, 16-bit and 32-bit, taking a validated [`Bdf`] and an
//! offset the crate has already validated. The model never writes, so
//! the BAR size-probe protocol (write all-ones, read back) belongs to
//! the port layer, which then feeds the read-back to [`bar`]'s
//! decoders as a value (tickets CEP-129 and CEP-130).
//!
//! # Determinism and boundedness
//!
//! All state is bounded and caller-owned: the registry is a slice
//! backing, the bridge list is a caller slice, the BAR set is a fixed
//! array. Every loop is bounded (the capability walk by the
//! distinct-position count, the parent-chain walk by the list length),
//! and the driver match is a two-pass scan with a documented order
//! (exact vendor/device pair first, then vendor plus class) so the
//! same device and table always bind the same driver.
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed [`PciError`]; eighteen
//! variants cover the addressing, presence, BAR, bridge, capability,
//! placement, and registry failure modes, every variant is reachable
//! through the public API, and every rejection is total (no panic, no
//! unwrap) and transactional where state is involved (the registry
//! mutates nothing on a rejected insert).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 1.2/5.1/5.3 surfaces: config-space addressing
//! and identity decode with presence classification, header dispatch,
//! BAR decode and sizing with 64-bit pairing, bridge bus-window and
//! tree validation, MSI-X capability discovery and table placement,
//! the device registry, and the two-tier driver match. UNDEFINED at
//! this increment, declared here rather than silently assumed: the
//! real config-space port (ECAM or CF8/CFC, ticket CEP-129), resource
//! assignment (BAR programming and bus-window programming against
//! civ-pmm, ticket CEP-130), MSI/MSI-X vector programming against
//! civ-intr (ticket CEP-131), hotplug semantics, interrupt routing,
//! PCIe extended capabilities above 0xFF, the type-2 CardBus header,
//! and multi-segment domains.
//!
//! # Integration points
//!
//! Depends on: nothing at this increment (the read trait is the
//! seam). Declared future dependencies: the hardware port of ticket
//! CEP-129 (implements [`PciConfig`]), the physical allocator of
//! ticket CEP-130 (consumes decoded BAR and bridge windows), and the
//! interrupt subsystem of ticket CEP-131 (consumes validated MSI-X
//! placements). Depended on by: the driver framework (design.md 5.1;
//! the registry's records and match results are the binding input)
//! and the platform-init PCI enumeration walk (design.md 1.2).
//!
//! # Concurrency
//!
//! All types are single-owner values over caller backing; nothing is
//! shared between CPUs, and the borrow checker enforces one registry
//! owner per backing slice. The design.md 3.5 synchronization
//! increment defines any future cross-CPU contract.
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

pub mod bar;
pub mod bridge;
pub mod config;
pub mod error;
pub mod msix;
pub mod registry;

#[cfg(kani)]
mod proofs;

pub use bar::{BarKind, BarProbe, BarRegion, BarSet, BAR_SLOTS_TYPE0, BAR_SLOTS_TYPE1};
pub use bridge::{BridgeRecord, Window};
pub use config::{
    Bdf, ClassCode, FunctionInfo, HeaderType, PciConfig, Presence, ABSENT_VENDOR_ID, MAX_DEVICE,
    MAX_FUNCTION,
};
pub use error::PciError;
pub use msix::{MsixCap, MsixTable};
pub use registry::{DeviceRecord, DeviceRegistry, DriverRule};
