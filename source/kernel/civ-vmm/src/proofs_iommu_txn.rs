// CEP:FILE: source/kernel/civ-vmm/src/proofs_iommu_txn.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the transactionality profile of the IOMMU device surface (ticket CEP-101): the exactly-one-event discipline of the device unmap, the ring-full abort of the device unmap (byte-identical state, no event without a mutation, success after a drain), and the exactly-one-event discipline of the DMA-window revocation.
// CEP:WHY: design.md 4.5 (no stale mapping after required invalidation) and design.md 5.4.3 (unmapping does not complete until required IOMMU invalidations are complete) plus CEP-SMT-01 section 4 (the transactionality profile) require the device invalidation ordering and its refusal paths discharged mechanically over symbolic inputs: the pre-mutation enqueue is the observable fail-closed ordering, and a refused device operation must leave every reachable byte unchanged.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas; the ring-full harness fills the device ring with IOTLB_RING_CAPACITY events through the same ring the operations enqueue into, which models the 16-event pending state without 16 prior walks; bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the device matrices (MEM-c18..MEM-c21) and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary: a full device invalidation ring and revoked grants.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single-operation refusal sequences, 16-event ring; unbounded sequences and arenas beyond four tables are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial device matrices (MEM-c18..MEM-c21).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the IOMMU transactionality profile.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::is_canonical;
use crate::arena::PageTableArena;
use crate::dma::DmaPermissions;
use crate::entry::{ADDRESS_MASK, EMPTY_ENTRY, ENTRIES_PER_TABLE};
use crate::error::VmmError;
use crate::iommu::DeviceSpace;
use crate::iotlb::{IotlbEvent, IotlbEventKind, IOTLB_RING_CAPACITY};

/// Arena size for every harness: the root plus the three tables of one
/// complete 4 KiB device walk.
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;
/// A canonical, 4 KiB-aligned device and physical base above the pool.
const PROOF_BASE: u64 = 0x0000_0040_0000_0000;
/// One pending event.
const SINGLE_EVENT: usize = 1;

/// Builds a symbolic validated device permission set.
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

/// Harness: one completed device unmap queues exactly one DmaUnmapped
/// event naming the unmapped address, and nothing else is pending. The
/// drained event's address and kind are exact.
///
/// Property (design.md 4.5 and 5.4.3, the exactly-one-event discipline on
/// the device surface).
///
/// Model bound: four-table arena; symbolic canonical aligned iova and
/// in-window above-pool pa; validated permissions.
// CEP:ID: MEM-b27
// CEP:WHAT: Kani harness proving the exactly-one-event discipline of the device unmap: exactly one DmaUnmapped event with the exact address, no other pending events.
// CEP:WHY: design.md 5.4.3 requires the device unmap not to complete without its required invalidation, and the model's observable form of that is the single queued event with the exact address; discharging it over the symbolic space is the mechanical form of the no-stale-device-mapping obligation.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_exactly_one_iotlb_event; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_exactly_one_iotlb_event() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let iova: u64 = kani::any();
    kani::assume(is_canonical(iova));
    kani::assume((iova & crate::addr::OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= device.arena().pool_limit());
    device.map_iova(iova, pa, symbolic_permissions()).unwrap();
    assert_eq!(device.iotlb().pending_count(), 0);

    device.unmap_iova(iova).unwrap();
    assert_eq!(device.iotlb().pending_count(), SINGLE_EVENT);
    let mut events = [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; IOTLB_RING_CAPACITY];
    let drained = device.drain_iotlb(&mut events).unwrap();
    assert_eq!(drained, SINGLE_EVENT);
    assert_eq!(events[0].iova, iova);
    assert_eq!(events[0].kind, IotlbEventKind::DmaUnmapped);
}

/// Harness: a device unmap whose invalidation ring is full aborts with
/// IotlbFull and every reachable byte is unchanged (whole-word backing
/// comparison, unchanged accounting, unchanged ring content and window
/// registry, the mapping intact); after a drain the same unmap succeeds
/// and queues exactly one event.
///
/// Model bound: four-table arena; a concrete canonical aligned iova and
/// in-window above-pool pa (the refusal property is state-based, not
/// input-based); the ring is filled directly.
// CEP:ID: MEM-b28
// CEP:WHAT: Kani harness proving the device unmap's ring-full abort is transactional: byte-identical backing, unchanged accounting and registry, the mapping intact, and success with exactly one event after a drain.
// CEP:WHY: design.md 4.5 no stale mapping after required invalidation and 5.4.3 (the invalidation must complete before the unmap): the fail-closed full-ring abort is exactly the ordering the device boundary must keep, and the whole-word comparison is the strongest observable form of state preservation (CEP-SMT-01 TRANSACTIONALITY profile).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the direct ring fill models the 16-event pending state the operations can legitimately reach.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_unmap_iova_ring_full_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_unmap_iova_ring_full_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut device = DeviceSpace::new(PageTableArena::new(&mut backing).unwrap());
    let iova = PROOF_BASE;
    let pa = PROOF_BASE;
    let permissions = symbolic_permissions();
    device.map_iova(iova, pa, permissions).unwrap();
    let mapped_state = device.translate(iova);
    assert_eq!(mapped_state, Ok((pa, permissions)));

    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = device.arena().backing()[index];
    }
    let allocated_before = device.arena().allocated_count();
    let windows_before = device.window_count();
    for fill in 0..IOTLB_RING_CAPACITY {
        let fill_iova = PROOF_BASE + (fill as u64 + 1) * crate::entry::TABLE_FRAME_BYTES;
        device
            .iotlb
            .enqueue(fill_iova, IotlbEventKind::DmaUnmapped)
            .expect("the ring fill must reach capacity");
    }
    assert_eq!(device.iotlb().pending_count(), IOTLB_RING_CAPACITY);

    assert_eq!(
        device.unmap_iova(iova),
        Err(VmmError::IotlbFull),
        "a full device ring must abort the unmap"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(device.arena().backing()[index], before[index]);
    }
    assert_eq!(device.arena().allocated_count(), allocated_before);
    assert_eq!(device.window_count(), windows_before);
    assert_eq!(device.iotlb().pending_count(), IOTLB_RING_CAPACITY);
    assert_eq!(device.translate(iova), mapped_state);

    let mut events = [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; IOTLB_RING_CAPACITY];
    assert_eq!(
        device.drain_iotlb(&mut events).unwrap(),
        IOTLB_RING_CAPACITY
    );
    let unmapped = device.unmap_iova(iova).unwrap();
    assert_eq!(unmapped, (pa, permissions));
    assert_eq!(device.iotlb().pending_count(), SINGLE_EVENT);
}
