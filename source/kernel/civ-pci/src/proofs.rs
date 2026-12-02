// CEP:FILE: source/kernel/civ-pci/src/proofs.rs
// CEP:WHAT: The five Kani bounded model-checking harnesses for the PCI model: presence-classification totality over the full symbolic u16 vendor space, exact BAR size decode (power of two, nonzero, or the typed rejection), the bridge bus-window containment classification over the full symbolic bus-number triples, the overflow-safe MSI-X table-fit iff property, and the registry's duplicate rejection with exact length conservation over a bounded symbolic insert sequence.
// CEP:WHY: design.md 1.2 (PCI enumeration, PCI bridge management, MSI/MSI-X configuration) and 5.1 (device registry) make these classifications and conservation properties mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with symbolic adversaries per threat model TM-1.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Declared model bounds: the presence and bridge harnesses take full symbolic u16/u8 inputs (their domains are finite and small); the BAR harness takes a full symbolic u32 read-back; the MSI-X harness bounds the BAR base (at most 2^32) and size (a nonzero power of two at most 2^20) while the table offset is fully symbolic u64 (the checked-overflow arm is exercised) and the entry count is fully symbolic u16; the registry harness bounds the backing to three slots with in-range symbolic addresses. Per-harness unwind bounds are declared on each harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness <name>; per-harness logs at integration in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-1 device adversary (forged vendor ids, read-backs, bus triples, table registers) and the TM-2 caller adversary (forged registry addresses) with kani::any over the declared domains.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-pci --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: the presence, BAR, and bridge harnesses cover their full finite input domains (u16 vendor, u32 read-back, u8 triples) with no sampling; the MSI-X harness bounds the BAR window (base at most 2^32, size a power of two at most 2^20) with a fully symbolic u64 table offset and u16 entry count; the registry harness drives three inserts over a three-slot backing. Unbounded universality is not claimed; the adversarial unit matrix across the tests/pci_*_tests.rs files and the runtime fail-closed checks mitigate beyond the bounds.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the PCI model.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in
//! verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::bar::{bar_size, BarKind, BAR_MEM_BASE_MASK};
use crate::bridge::validate_bus_triple;
use crate::config::{
    classify_presence, Bdf, ClassCode, HeaderType, Presence, ABSENT_VENDOR_ID, MAX_DEVICE,
    MAX_FUNCTION,
};
use crate::error::PciError;
use crate::msix::{msix_table_fits, MSIX_ENTRY_SIZE};
use crate::registry::{DeviceRecord, DeviceRegistry};

/// Registry backing slot count for the uniqueness harness.
pub(crate) const PROOF_REGISTRY_SLOTS: usize = 3;
/// BAR base bound for the table-fit harness.
pub(crate) const PROOF_BAR_BASE_MAX: u64 = 1 << 32;
/// BAR size bound for the table-fit harness.
pub(crate) const PROOF_BAR_SIZE_MAX: u64 = 1 << 20;
/// Vendor identity constant for the registry harness.
pub(crate) const PROOF_VENDOR: u16 = 0x1AF4;
/// Device identity constant for the registry harness.
pub(crate) const PROOF_DEVICE: u16 = 0x1000;

/// Harness: presence-classification totality. Over the complete
/// symbolic u16 vendor space, the classification is exactly the
/// absent-value predicate: a vendor classifies Absent iff it equals
/// 0xFFFF and Present otherwise, with no third outcome and no panic.
// CEP:ID: CS-e11
// CEP:WHAT: Proves the presence classification is the exact iff over the full vendor-id domain.
// CEP:WHY: Discharges the design.md 1.2 bus-enumeration presence rule (CIV-REQ-009) over the whole finite domain: the scan's skip decision is total and exact, so a forged vendor id can neither crash the scan nor misclassify absence.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the input domain is the complete u16 space (no sampling; the domain is finite).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness proof_presence_classification_total; log at integration in verification/evidence/kani/.
// CEP:SECURITY: Models the TM-1 forged-vendor adversary over the full domain.
#[kani::proof]
#[kani::unwind(8)]
fn proof_presence_classification_total() {
    let vendor: u16 = kani::any();
    let presence = classify_presence(vendor);
    let absent = vendor == ABSENT_VENDOR_ID;
    assert_eq!(
        presence == Presence::Absent,
        absent,
        "absence is not the exact vendor predicate"
    );
    assert_eq!(
        presence == Presence::Present,
        !absent,
        "presence is not the exact vendor predicate"
    );
}

/// Harness: exact BAR size decode. Over the complete symbolic u32
/// read-back space, the decode is exact: a masked read-back of zero
/// yields BarSizeZero, a complement-plus-one that is not a power of
/// two yields BarNotPowerOfTwo, and otherwise the size equals the
/// independent complement-plus-one and is a nonzero power of two.
// CEP:ID: CS-e12
// CEP:WHAT: Proves the BAR size decode is exact: the outcome is one of the two typed rejections or the exact power-of-two size, over the full read-back domain.
// CEP:WHY: Discharges the design.md 1.2 resource-allocation sizing contract (CIV-REQ-009) over the whole finite domain: a forged read-back can only produce a rejected decode or the exact size the device's bits encode, never a bogus accepted size.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the input domain is the complete u32 read-back space for a 32-bit memory BAR (the upper dword is unused and passed as zero).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness proof_bar_size_decode_exact; log at integration in verification/evidence/kani/.
// CEP:SECURITY: Models the TM-1 forged-read-back adversary over the full domain.
#[kani::proof]
#[kani::unwind(10)]
fn proof_bar_size_decode_exact() {
    let readback: u32 = kani::any();
    let outcome = bar_size(BarKind::Memory32, readback, 0);
    let masked = readback & BAR_MEM_BASE_MASK;
    let inverted = (!masked).wrapping_add(1);
    if masked == 0 {
        assert_eq!(
            outcome.unwrap_err(),
            PciError::BarSizeZero,
            "a zero-masked read-back must be the typed zero rejection"
        );
    } else if inverted & inverted.wrapping_sub(1) != 0 {
        assert_eq!(
            outcome.unwrap_err(),
            PciError::BarNotPowerOfTwo,
            "a non-power-of-two complement must be the typed power rejection"
        );
    } else {
        let size = outcome.unwrap();
        assert_eq!(
            size,
            u64::from(inverted),
            "the accepted size is not the exact complement-plus-one"
        );
        assert_ne!(size, 0, "an accepted size is zero");
        assert_eq!(
            size & size.wrapping_sub(1),
            0,
            "an accepted size is not a power of two"
        );
    }
}

/// Harness: bridge bus-window containment classification. Over the
/// complete symbolic u8 triple space, the validation is exact: Ok
/// exactly when primary < secondary and secondary <= subordinate, and
/// the typed BridgeWindowInvalid rejection otherwise, with no panic.
// CEP:ID: CS-e13
// CEP:WHAT: Proves the bridge triple validation is the exact iff over the full bus-number domain.
// CEP:WHY: Discharges the design.md 1.2 PCI bridge management primary/secondary/subordinate rule (CIV-REQ-009) over the whole finite domain: a forged bus triple is either the legal containment shape or the typed rejection, never a silent acceptance.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the input domain is the complete u8 triple space (no sampling; the domain is finite).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness proof_bridge_window_containment; log at integration in verification/evidence/kani/.
// CEP:SECURITY: Models the TM-1 forged-bus-triple adversary over the full domain.
#[kani::proof]
#[kani::unwind(8)]
fn proof_bridge_window_containment() {
    let primary: u8 = kani::any();
    let secondary: u8 = kani::any();
    let subordinate: u8 = kani::any();
    let outcome = validate_bus_triple(primary, secondary, subordinate);
    let valid = primary < secondary && secondary <= subordinate;
    if valid {
        assert!(outcome.is_ok(), "a valid triple was rejected");
    } else {
        assert_eq!(
            outcome.unwrap_err(),
            PciError::BridgeWindowInvalid,
            "an invalid triple was not the typed rejection"
        );
    }
}

/// Harness: MSI-X table fit inside a BAR window, overflow-safe. The
/// BAR window is a symbolic base (at most 2^32) with a symbolic
/// nonzero power-of-two size (at most 2^20); the table offset is fully
/// symbolic u64 (so the checked-add overflow arm is exercised) and the
/// entry count is fully symbolic u16 (the length is the count times
/// the entry size). The fit predicate equals the independent
/// subtraction-based reference exactly, and an offset whose sum with
/// the length overflows u64 always classifies false.
// CEP:ID: CS-e14
// CEP:WHAT: Proves the table-fit predicate is the exact iff (offset + length at most size) with checked arithmetic, including the overflow arm.
// CEP:WHY: Discharges the design.md 1.2 MSI/MSI-X table-inside-BAR placement rule (CIV-REQ-009): a forged table register can only be rejected, and overflowing arithmetic fails closed to false instead of wrapping a table pointer into the window.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: base at most 2^32 (so base + size is representable, matching the validated BAR decode contract), size a nonzero power of two at most 2^20, fully symbolic u64 offset and u16 entry count (length at most 0xFFFF times the entry size).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness proof_msix_table_fits_bar; log at integration in verification/evidence/kani/.
// CEP:SECURITY: Models the TM-1 forged-table-register adversary, including the wrap attempt near the u64 ceiling.
#[kani::proof]
#[kani::unwind(10)]
fn proof_msix_table_fits_bar() {
    let base: u64 = kani::any();
    kani::assume(base <= PROOF_BAR_BASE_MAX);
    let size: u64 = kani::any();
    kani::assume(size != 0);
    kani::assume(size & size.wrapping_sub(1) == 0);
    kani::assume(size <= PROOF_BAR_SIZE_MAX);
    let offset: u64 = kani::any();
    let entries: u16 = kani::any();
    let length = u64::from(entries) * MSIX_ENTRY_SIZE;
    let fits = msix_table_fits(base, size, offset, length);
    let expected = if offset > size {
        false
    } else {
        size - offset >= length
    };
    assert_eq!(fits, expected, "the fit predicate is not the exact iff");
    if offset.checked_add(length).is_none() {
        assert!(!fits, "an overflowing table extent classified as fitting");
    }
}

/// Harness: registry uniqueness and conservation. A three-slot
/// registry takes a first symbolic record, a second fully symbolic
/// record, and a forced duplicate of the first: the first insert
/// succeeds; the second succeeds exactly when the two addresses
/// differ and is the typed duplicate rejection otherwise (with the
/// length unchanged); the forced duplicate is always rejected; the
/// final length is exactly the count of distinct addresses; and every
/// lookup by a present address resolves to the record carrying that
/// address (the second address is always present after the sequence:
/// either as the second record or, when the addresses are equal, as
/// the first).
// CEP:ID: CS-e15
// CEP:WHAT: Proves duplicate inserts are rejected transactionally and the registry length is the exact distinct-address count (conservation).
// CEP:WHY: Discharges the design.md 5.1 device registry uniqueness contract (CIV-REQ-009): a duplicate address can neither extend the registry nor shadow a record, and every accepted insert advances the count by exactly one.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: three-slot backing; symbolic addresses constrained to the validated Bdf ranges (device at most 31, function at most 7); identity fields fixed constants.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pci --harness proof_registry_bdf_unique; log at integration in verification/evidence/kani/.
// CEP:SECURITY: Models the TM-2 duplicate-insert adversary with fully symbolic addresses.
#[kani::proof]
#[kani::unwind(28)]
fn proof_registry_bdf_unique() {
    let mut backing = [None; PROOF_REGISTRY_SLOTS];
    let mut registry = DeviceRegistry::new(&mut backing);
    let first_bus: u8 = kani::any();
    let first_device: u8 = kani::any();
    kani::assume(first_device <= MAX_DEVICE);
    let first_function: u8 = kani::any();
    kani::assume(first_function <= MAX_FUNCTION);
    let first = Bdf::new(first_bus, first_device, first_function).unwrap();
    let identity = ClassCode::from_parts(0, 0, 0, 0);
    let record_a = DeviceRecord::new(
        first,
        PROOF_VENDOR,
        PROOF_DEVICE,
        identity,
        HeaderType::Device,
    );
    assert!(registry.insert(record_a).is_ok(), "the first insert failed");
    assert_eq!(
        registry.len(),
        1,
        "the first insert changed the length wrongly"
    );

    let second_bus: u8 = kani::any();
    let second_device: u8 = kani::any();
    kani::assume(second_device <= MAX_DEVICE);
    let second_function: u8 = kani::any();
    kani::assume(second_function <= MAX_FUNCTION);
    let second = Bdf::new(second_bus, second_device, second_function).unwrap();
    let record_b = DeviceRecord::new(
        second,
        PROOF_VENDOR,
        PROOF_DEVICE,
        identity,
        HeaderType::Device,
    );
    let distinct = first != second;
    let outcome = registry.insert(record_b);
    if distinct {
        assert!(outcome.is_ok(), "a distinct insert was rejected");
        assert_eq!(
            registry.len(),
            2,
            "a distinct insert changed the length wrongly"
        );
    } else {
        assert_eq!(
            outcome.unwrap_err(),
            PciError::DuplicateDevice,
            "a duplicate insert was not the typed rejection"
        );
        assert_eq!(registry.len(), 1, "a rejected insert changed the length");
    }

    assert_eq!(
        registry.insert(record_a).unwrap_err(),
        PciError::DuplicateDevice,
        "the forced duplicate was not the typed rejection"
    );
    let expected_len = if distinct { 2 } else { 1 };
    assert_eq!(
        registry.len(),
        expected_len,
        "the registry length is not the exact distinct count"
    );
    assert!(registry.find(first).is_some(), "the first record was lost");
    assert!(
        registry.find(second).is_some(),
        "the second address is absent after the sequence"
    );
    assert_eq!(
        registry.find(second).map(|record| record.bdf()),
        Some(second),
        "the resolved record did not carry the looked-up address"
    );
    assert_eq!(
        registry.find(first).map(|record| record.bdf()),
        Some(first),
        "the first record's address drifted"
    );
}
