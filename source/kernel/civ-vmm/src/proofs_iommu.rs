// CEP:FILE: source/kernel/civ-vmm/src/proofs_iommu.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the IOMMU device-space surface (ticket CEP-101): the device map/unmap inverse over symbolic addresses, permissions, and in-window physical targets; the fail-closed translate for any device address outside the granted set (the design.md 4.5 no-unauthorized-DMA-access property); the double-map transactionality; and the page-table pool exclusion on the device surface.
// CEP:WHY: design.md 4.5 (no unauthorized DMA access) is the security obligation of the second-level translation boundary and standards 54.1 requires it discharged mechanically over symbolic inputs: the inverse property is the observable contract of the device mapping pair, the outside-grant refusal is the exact fail-closed statement of the obligation, and the pool exclusion is the control-structure aliasing guard at the device boundary.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas (2048 backing words) fit one complete device walk chain; symbolic device addresses span the canonical 4 KiB-aligned space; symbolic physical addresses span the encodable window above the pool; symbolic permissions span the validated set (read set, write either); bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the device matrices (MEM-c18..MEM-c21) and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full canonical device address space, the full in-window above-pool physical space, and the full permission set.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single-mapping and single-window sequences; unbounded sequences, arenas beyond four tables, and multiprocessor interleavings are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial device matrices (MEM-c18..MEM-c21).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the IOMMU device-space surface.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::is_canonical;
use crate::arena::PageTableArena;
use crate::dma::DmaPermissions;
use crate::entry::{ADDRESS_MASK, EMPTY_ENTRY, ENTRIES_PER_TABLE};
use crate::error::VmmError;
use crate::iommu::DeviceSpace;

/// Arena size for every harness: the root plus the three tables of one
/// complete 4 KiB device walk.
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// Fresh tables one device map allocates in a fresh chain (PDPT, PD, PT).
const FRESH_DEVICE_TABLES: u64 = 3;
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;
/// One pending event.
const SINGLE_EVENT: usize = 1;

/// Builds a symbolic validated device permission set (read set; the
/// write-only and empty combinations are refused by validate).
// CEP:WHAT: Harness-local symbolic permission generator.
// CEP:WHY: The validated device permission space is exactly read-set with write either; one generator keeps every harness's assume discipline identical.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: DmaPermissions::validate refuses write-only and empty grants.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo kani -p civ-vmm device harnesses.
fn symbolic_permissions() -> DmaPermissions {
    let write: bool = kani::any();
    DmaPermissions { read: true, write }
}

/// Harness: the device map/unmap inverse. Mapping one symbolic device page
/// and unmapping it returns the exact physical address and permissions, the
/// translate answer in between is exact, the arena accounting returns to
/// the baseline, and exactly one DmaUnmapped event is pending.
///
/// Property (design.md 4.2/4.5 mapping correctness on the device surface).
///
/// Model bound: four-table arena; symbolic canonical 4 KiB-aligned iova;
/// symbolic in-window above-pool pa; validated permissions.
// CEP:ID: MEM-b23
// CEP:WHAT: Kani harness proving the device map/unmap inverse: exact (pa, permissions) return, exact translate answer, accounting back to baseline, and exactly one queued DmaUnmapped event.
// CEP:WHY: design.md 4.5 mapping correctness and resource accounting on the second-level surface; the inverse property is the observable contract of the device mapper and unmapper pair over the symbolic page space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_map_unmap_iova_inverse; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_map_unmap_iova_inverse() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = device.arena().allocated_count();
    let iova: u64 = kani::any();
    kani::assume(is_canonical(iova));
    kani::assume((iova & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= device.arena().pool_limit());
    let permissions = symbolic_permissions();

    device.map_iova(iova, pa, permissions).unwrap();
    assert_eq!(device.translate(iova), Ok((pa, permissions)));
    assert_eq!(
        device.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_DEVICE_TABLES
    );
    assert_eq!(
        device.arena().allocated_count() + device.arena().free_popcount(),
        PROOF_TABLES as u64
    );

    let unmapped = device.unmap_iova(iova).unwrap();
    assert_eq!(
        unmapped,
        (pa, permissions),
        "the device unmap must return the exact mapping"
    );
    assert_eq!(
        device.translate(iova),
        Err(VmmError::NotMapped),
        "the device unmap must remove the mapping"
    );
    assert_eq!(device.arena().allocated_count(), baseline);
    assert_eq!(
        device.arena().allocated_count() + device.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    assert_eq!(device.iotlb().pending_count(), SINGLE_EVENT);
}

/// Harness: a device address outside every grant fails closed on
/// translate. One symbolic page is granted; a second symbolic address
/// distinct from it (and from the window range, which is empty) refuses
/// with the typed NotMapped error. This is the design.md 4.5
/// no-unauthorized-DMA-access property in its observable form.
///
/// Model bound: four-table arena; one granted page; symbolic distinct
/// canonical aligned probe address.
// CEP:ID: MEM-b24
// CEP:WHAT: Kani harness proving translate fails closed for every device address outside the granted set: the typed NotMapped refusal, never a translation.
// CEP:WHY: design.md 4.5 no unauthorized DMA access; the fail-closed refusal outside grants is exactly the obligation the second-level boundary exists to discharge, discharged here over the symbolic address space rather than by inspection.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the window registry is empty in this harness.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_translate_fail_closed_outside_grants; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_translate_fail_closed_outside_grants() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let granted: u64 = kani::any();
    kani::assume(is_canonical(granted));
    kani::assume((granted & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= device.arena().pool_limit());
    device
        .map_iova(granted, pa, symbolic_permissions())
        .unwrap();

    let probe: u64 = kani::any();
    kani::assume(is_canonical(probe));
    kani::assume(probe != granted);
    assert_eq!(
        device.translate(probe),
        Err(VmmError::NotMapped),
        "a device address outside every grant must fail closed"
    );
}

/// Harness: mapping a second page over an occupied device slot refuses
/// with the typed DoubleMap error and leaves every reachable byte
/// unchanged. The transactional profile of the device double map.
///
/// Model bound: four-table arena; one granted page; the same address
/// re-granted.
// CEP:ID: MEM-b25
// CEP:WHAT: Kani harness proving the device double-map refusal is transactional: the typed DoubleMap error with the whole-word state comparison unchanged and no event queued.
// CEP:WHY: design.md 4.5 no unauthorized mapping at the device boundary: a second grant over a live device page must not silently remap it, and the refusal must leave the hierarchy byte-identical (CEP-SMT-01 TRANSACTIONALITY profile).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_device_double_map_is_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_device_double_map_is_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let iova: u64 = kani::any();
    kani::assume(is_canonical(iova));
    kani::assume((iova & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= device.arena().pool_limit());
    let permissions = symbolic_permissions();
    device.map_iova(iova, pa, permissions).unwrap();
    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = device.arena().backing()[index];
    }
    let allocated_before = device.arena().allocated_count();

    let second_pa: u64 = kani::any();
    kani::assume((second_pa & !ADDRESS_MASK) == 0);
    kani::assume(second_pa >= device.arena().pool_limit());
    assert_eq!(
        device.map_iova(iova, second_pa, symbolic_permissions()),
        Err(VmmError::DoubleMap)
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(device.arena().backing()[index], before[index]);
    }
    assert_eq!(device.arena().allocated_count(), allocated_before);
    assert_eq!(device.iotlb().pending_count(), 0);
}

/// Harness: a physical address inside the page-table pool is refused as a
/// device target (PaInPool) with nothing mutated, for every symbolic
/// in-window below-limit address.
///
/// Property (the control-structure aliasing guard at the device boundary).
///
/// Model bound: four-table arena (pool limit 0x4000); symbolic pa below the
/// limit and above zero.
// CEP:ID: MEM-b26
// CEP:WHAT: Kani harness proving the device pool-exclusion refusal: a page-table frame can never become a device translation target.
// CEP:WHY: design.md 4.5 no invalid cross-domain aliasing and threat model TM-2: a device page mapping a page-table frame would let a device read and write the control structures of the translation hierarchy itself; the refusal is the guard and is discharged over the symbolic below-pool space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_device_pool_exclusion; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_device_pool_exclusion() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let pool_limit = device.arena().pool_limit();
    let iova: u64 = kani::any();
    kani::assume(is_canonical(iova));
    kani::assume((iova & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume(pa < pool_limit);
    assert_eq!(
        device.map_iova(iova, pa, symbolic_permissions()),
        Err(VmmError::PaInPool),
        "a page-table frame must never become a device target"
    );
    assert_eq!(device.arena().allocated_count(), ROOT_ALLOCATED);
    assert_eq!(device.iotlb().pending_count(), 0);
}

/// Harness: the covering-leaf offset contract of device translate. A
/// symbolic in-page offset of a mapped device page translates to the
/// page's base physical address and its permissions (the answer is the
/// leaf, not the offset-adjusted address).
///
/// Model bound: four-table arena; one granted symbolic page; symbolic
/// offset strictly below the page size.
// CEP:ID: MEM-b33
// CEP:WHAT: Kani harness proving the covering-leaf offset contract: translate of a mapped page's interior answers with the page base and the granted permissions.
// CEP:WHY: design.md 4.2 mapping interfaces return leaf bases (callers add offsets themselves); the device translate must match the CPU-side contract exactly, and the interior probe over the symbolic offset space is the mechanical form.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the offset stays inside the page.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_translate_covering_leaf_offset; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_translate_covering_leaf_offset() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let iova: u64 = kani::any();
    kani::assume(is_canonical(iova));
    kani::assume((iova & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= device.arena().pool_limit());
    let permissions = symbolic_permissions();
    device.map_iova(iova, pa, permissions).unwrap();

    let offset: u64 = kani::any();
    kani::assume(offset < crate::entry::TABLE_FRAME_BYTES);
    assert_eq!(
        device.translate(iova + offset),
        Ok((pa, permissions)),
        "translate answers with the covering leaf's base, not the adjusted address"
    );
}
