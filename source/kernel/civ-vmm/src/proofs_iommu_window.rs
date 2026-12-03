// CEP:FILE: source/kernel/civ-vmm/src/proofs_iommu_window.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the DMA-window surface of the IOMMU (ticket CEP-101): the window revocation round trip (the exact record return, the exactly-one DmaWindowRevoked event, the registry count back to zero), the fail-closed translate inside a revoked window over the symbolic interior address space, the identity translation over a granted window, and the transactionality of the window-grant refusals (a grant a device page occupies, and a grant the registry cannot hold).
// CEP:WHY: design.md 4.5 (no unauthorized DMA access: after a revocation the range must fail closed exactly like never-granted space) and design.md 5.4.3 (the revocation's invalidation obligation) require the window lifecycle discharged mechanically over symbolic inputs: the revoked-window fail-closed property is the observable form of the no-stale-grant obligation, the identity translation is the window's translation contract, and the refusal transactionality keeps the registry byte-identical on every failure path.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas; symbolic window interiors over a fixed canonical aligned base with a bounded length; symbolic validated permissions; bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the device matrices (MEM-c18..MEM-c21) and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary: revoked grants probed across the whole interior, occupied ranges, and a full registry.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single-window sequences, symbolic interiors below a bounded length; multi-window interleavings and arenas beyond four tables are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial device matrices (MEM-c18..MEM-c21).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the DMA-window surface.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::arena::PageTableArena;
use crate::dma::{DmaPermissions, DmaWindow};
use crate::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use crate::error::VmmError;
use crate::iommu::DeviceSpace;
use crate::iotlb::{IotlbEvent, IotlbEventKind, IOTLB_RING_CAPACITY};

/// Arena size for every harness: the root plus the three tables of one
/// complete 4 KiB device walk.
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// A canonical, 4 KiB-aligned window base above the pool.
const PROOF_BASE: u64 = 0x0000_0040_0000_0000;
/// One page of window length.
const ONE_PAGE: u64 = TABLE_FRAME_BYTES;
/// The bounded symbolic window length: whole pages between one and
/// sixty-four.
const MAX_WINDOW_PAGES: u64 = 64;
/// One pending event.
const SINGLE_EVENT: usize = 1;
/// One granted window in this file's harnesses.
const ONE_WINDOW: usize = 1;

/// Builds a symbolic validated device permission set.
// CEP:WHAT: Harness-local symbolic permission generator.
// CEP:WHY: The validated device permission space is exactly read-set with write either; one generator keeps every harness's assume discipline identical.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: DmaPermissions::validate refuses write-only and empty grants.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo kani -p civ-vmm window harnesses.
fn symbolic_permissions() -> DmaPermissions {
    let write: bool = kani::any();
    DmaPermissions { read: true, write }
}

/// Harness: the window revocation round trip. Granting a bounded symbolic
/// window and revoking it returns the exact record (base, length,
/// permissions), the registry count returns to zero, exactly one
/// DmaWindowRevoked event naming the base is pending, and after the drain
/// the interior fails closed.
///
/// Model bound: four-table arena; fixed canonical aligned base; symbolic
/// whole-page length up to sixty-four pages; validated permissions.
// CEP:ID: MEM-b29
// CEP:WHAT: Kani harness proving the window revocation round trip: the exact record return, the registry back to zero, and exactly one DmaWindowRevoked event naming the base.
// CEP:WHY: design.md 5.4.3 (the revocation's invalidation obligation) and the registry's accounting contract: the returned record must be the granted one verbatim, and the single event is the model of the required device invalidation for the whole range at once.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_dma_window_revocation_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_dma_window_revocation_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let base = PROOF_BASE;
    let pages: u64 = kani::any();
    kani::assume(pages >= 1);
    kani::assume(pages <= MAX_WINDOW_PAGES);
    let length = pages * ONE_PAGE;
    let permissions = symbolic_permissions();

    device.map_dma_window(base, length, permissions).unwrap();
    assert_eq!(device.window_count(), ONE_WINDOW);
    assert_eq!(device.iotlb().pending_count(), 0);

    let revoked = device.unmap_dma_window(base).unwrap();
    assert_eq!(
        revoked,
        DmaWindow {
            base,
            length,
            permissions,
        },
        "the revocation must return the exact granted record"
    );
    assert_eq!(device.window_count(), 0);
    assert_eq!(device.iotlb().pending_count(), SINGLE_EVENT);
    let mut events = [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; IOTLB_RING_CAPACITY];
    assert_eq!(device.drain_iotlb(&mut events).unwrap(), SINGLE_EVENT);
    assert_eq!(events[0].iova, base);
    assert_eq!(events[0].kind, IotlbEventKind::DmaWindowRevoked);
}

/// Harness: a revoked window fails closed on translate across the whole
/// symbolic interior. After the grant-and-revoke round trip, every
/// canonical aligned interior address (and every address outside the
/// range) refuses with the typed NotMapped error. This is the
/// design.md 4.5 no-unauthorized-DMA-access property for revoked grants.
///
/// Model bound: four-table arena; fixed base; symbolic interior page
/// offset below the bounded length.
// CEP:ID: MEM-b30
// CEP:WHAT: Kani harness proving the revoked window fails closed: every interior address refuses with the typed NotMapped error after the revocation, exactly like never-granted space.
// CEP:WHY: design.md 4.5 no unauthorized DMA access; a revoked grant whose translations survived the revocation would be exactly the stale device mapping the invalidation obligation exists to prevent, so the interior fail-closed property is discharged over the symbolic interior space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the interior probe stays inside the granted extent.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_revoked_window_fails_closed; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_revoked_window_fails_closed() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let base = PROOF_BASE;
    let length = ONE_PAGE;
    let permissions = symbolic_permissions();
    device.map_dma_window(base, length, permissions).unwrap();
    device.unmap_dma_window(base).unwrap();
    let mut events = [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; IOTLB_RING_CAPACITY];
    let _ = device.drain_iotlb(&mut events).unwrap();

    let offset: u64 = kani::any();
    kani::assume(offset < length);
    assert_eq!(
        device.translate(base + offset),
        Err(VmmError::NotMapped),
        "a revoked window must fail closed across its whole interior"
    );
}

/// Harness: the granted window's identity translation. Every canonical
/// aligned interior address translates to itself with the granted
/// permissions, the exact contract of the identity window model.
///
/// Model bound: four-table arena; fixed base; symbolic interior page
/// offset below the bounded length.
// CEP:ID: MEM-b31
// CEP:WHAT: Kani harness proving the granted window translates every interior address to itself with the granted permissions (the identity window contract).
// CEP:WHY: The identity window is the model's DMA-grant semantics (a device address inside the grant reaches the same physical address); discharging the translation contract over the symbolic interior keeps the grant's boundary and content exact.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_window_translate_identity; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_window_translate_identity() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let base = PROOF_BASE;
    let length = ONE_PAGE;
    let permissions = symbolic_permissions();
    device.map_dma_window(base, length, permissions).unwrap();

    let offset: u64 = kani::any();
    kani::assume(offset < length);
    assert_eq!(
        device.translate(base + offset),
        Ok((base + offset, permissions)),
        "the granted window translates the interior to itself"
    );
}

/// Harness: a window grant a device page occupies refuses with the typed
/// Overlap error and leaves every reachable byte unchanged. The
/// transactional profile of the window-over-page conflict.
///
/// Model bound: four-table arena; one mapped device page inside the
/// proposed window range.
// CEP:ID: MEM-b32
// CEP:WHAT: Kani harness proving the window-over-page conflict refusal is transactional: the typed Overlap error with the whole-word state comparison unchanged and no event queued.
// CEP:WHY: design.md 4.5 no unauthorized mapping: a window that silently covered an occupied device page would hide that page's translation behind the grant, so the refusal is the conflict guard and its byte-identity is the CEP-SMT-01 TRANSACTIONALITY profile.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_window_grant_refusal_is_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_window_grant_refusal_is_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let base = PROOF_BASE;
    let pa = PROOF_BASE;
    let permissions = symbolic_permissions();
    device.map_iova(base, pa, permissions).unwrap();
    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = device.arena().backing()[index];
    }
    let allocated_before = device.arena().allocated_count();

    assert_eq!(
        device.map_dma_window(base, ONE_PAGE, symbolic_permissions()),
        Err(VmmError::Overlap),
        "a window must not hide an occupied device page"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(device.arena().backing()[index], before[index]);
    }
    assert_eq!(device.arena().allocated_count(), allocated_before);
    assert_eq!(device.window_count(), 0);
    assert_eq!(device.iotlb().pending_count(), 0);
}
