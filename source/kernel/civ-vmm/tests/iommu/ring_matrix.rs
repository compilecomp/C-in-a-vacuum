// CEP:FILE: source/kernel/civ-vmm/tests/iommu/ring_matrix.rs
// CEP:WHAT: The device ring matrix (MEM-c21) as one module of the iommu test target: fresh-state counts, the exactly-one-event discipline of unmaps and revocations, FIFO drain order, the generation bump, the undersized-buffer refusal, and the ring-full abort with byte-identity until a drain.
// CEP:WHY: Standards 61.1 and 61.4; see the target root main.rs for the shared conventions.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI.
// CEP:ASSUMES: Host test target; see scaffold.rs.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm --test iommu.

//! The device ring matrix (MEM-c21).

use super::scaffold::*;
use civ_vmm::entry::TABLE_FRAME_BYTES;
use civ_vmm::error::VmmError;
use civ_vmm::iotlb::{IotlbEvent, IotlbEventKind, IOTLB_RING_CAPACITY};

#[test]
// CEP:ID: MEM-c21
// CEP:WHAT: Exercises the device ring matrix: fresh-state counts, map and grant queue nothing, exactly one DmaUnmapped event per completed device unmap with the right address, exactly one DmaWindowRevoked event per completed revocation, failed operations queue nothing, FIFO drain order across mixed kinds, one generation bump per non-empty drain only, the undersized-buffer refusal draining nothing, and the ring-full abort of the device unmap with byte-equality state preservation until a drain frees the ring.
// CEP:WHY: design.md 4.5 no stale mapping after required invalidation and design.md 5.4.3 (unmapping does not complete until required IOMMU invalidations are complete): the queued device event is the model of the required invalidation, so the exactly-one-event accounting, the atomic batch drain, and the fail-closed full-ring abort are the properties that make a stale device mapping without a queued event impossible through this API (standards 61.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the standard eight-table arena; device ring capacity 16 from the crate constant.
// CEP:COST: O(words) snapshot comparison for the ring-full abort.
// CEP:EVIDENCE: cargo test -p civ-vmm test_iotlb_ring_matrix; Kani harnesses proof_exactly_one_iotlb_event and proof_unmap_iova_ring_full_transactional.
fn test_iotlb_ring_matrix() {
    let mut device = build_device(TEST_TABLES);
    assert_eq!(device.iotlb().pending_count(), 0);
    assert_eq!(device.iotlb().generation(), 0);
    let mut events = drain_buffer();
    assert_eq!(device.drain_iotlb(&mut events), Ok(0));
    assert_eq!(device.iotlb().generation(), 0);

    device
        .map_iova(IOVA_PAGE, PA_4K, RW_PERM)
        .expect("fresh map");
    assert_eq!(device.iotlb().pending_count(), 0, "a map queues nothing");
    device
        .map_dma_window(WINDOW_BASE, ONE_PAGE, RW_PERM)
        .expect("fresh grant");
    assert_eq!(
        device.iotlb().pending_count(),
        0,
        "a window grant queues nothing"
    );

    device.unmap_iova(IOVA_PAGE).expect("first unmap");
    assert_eq!(device.iotlb().pending_count(), ONE_PENDING);
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));
    assert_eq!(events[FIRST_EVENT].iova, IOVA_PAGE);
    assert_eq!(events[FIRST_EVENT].kind, IotlbEventKind::DmaUnmapped);
    assert_eq!(device.iotlb().generation(), ONE_GENERATION);
    assert_eq!(device.drain_iotlb(&mut events), Ok(0));
    assert_eq!(
        device.iotlb().generation(),
        ONE_GENERATION,
        "an empty drain completes no device shootdown batch"
    );

    // Failed operations queue nothing.
    assert_eq!(
        device.unmap_iova(IOVA_PAGE).unwrap_err(),
        VmmError::NotMapped
    );
    assert_eq!(
        device.unmap_dma_window(WINDOW_ALT_BASE).unwrap_err(),
        VmmError::DmaWindowAbsent
    );
    assert_eq!(device.iotlb().pending_count(), 0);

    // Mixed kinds in FIFO order: a page unmap then a window revocation.
    device
        .map_iova(IOVA_PAGE, PA_4K, RW_PERM)
        .expect("map for the mixed batch");
    device.unmap_iova(IOVA_PAGE).expect("page unmap");
    device.unmap_dma_window(WINDOW_BASE).expect("window revoke");
    assert_eq!(device.iotlb().pending_count(), TWO_PENDING);
    let mut small = [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; ONE_PENDING];
    assert_eq!(
        device.drain_iotlb(&mut small).unwrap_err(),
        VmmError::InvalidArgument,
        "an undersized buffer must drain nothing"
    );
    assert_eq!(device.iotlb().pending_count(), TWO_PENDING);
    assert_eq!(device.iotlb().generation(), ONE_GENERATION);
    assert_eq!(device.drain_iotlb(&mut events), Ok(TWO_PENDING));
    assert_eq!(events[FIRST_EVENT].iova, IOVA_PAGE, "drain must be FIFO");
    assert_eq!(events[FIRST_EVENT].kind, IotlbEventKind::DmaUnmapped);
    assert_eq!(events[SECOND_EVENT].iova, WINDOW_BASE, "drain must be FIFO");
    assert_eq!(events[SECOND_EVENT].kind, IotlbEventKind::DmaWindowRevoked);
    assert_eq!(device.iotlb().generation(), TWO_GENERATIONS);

    // The ring-full abort: capacity events pending, the blocked unmap
    // refused with byte-identical state, then the drain and success.
    for step in 0..RING_PAGES {
        let iova = IOVA_PAGE + (step as u64) * TABLE_FRAME_BYTES;
        device
            .map_iova(iova, PA_4K, RW_PERM)
            .expect("ring fill map");
    }
    for step in 0..IOTLB_RING_CAPACITY {
        let iova = IOVA_PAGE + (step as u64) * TABLE_FRAME_BYTES;
        device.unmap_iova(iova).expect("ring fill unmap");
    }
    assert_eq!(device.iotlb().pending_count(), IOTLB_RING_CAPACITY);
    let blocked_iova = IOVA_PAGE + (BLOCKED_PAGE as u64) * TABLE_FRAME_BYTES;
    let before = snapshot(&device);
    assert_eq!(
        device.unmap_iova(blocked_iova).unwrap_err(),
        VmmError::IotlbFull,
        "a full device ring must abort the unmap before mutation"
    );
    assert_eq!(
        snapshot(&device),
        before,
        "an IotlbFull abort must mutate nothing"
    );
    assert_eq!(
        device.translate(blocked_iova),
        Ok((PA_4K, RW_PERM)),
        "the blocked page stays mapped"
    );
    assert_eq!(
        device.iotlb().pending_count(),
        IOTLB_RING_CAPACITY,
        "the aborted unmap enqueues nothing"
    );
    assert_eq!(device.drain_iotlb(&mut events), Ok(IOTLB_RING_CAPACITY));
    assert_eq!(
        events[FIRST_EVENT].iova, IOVA_PAGE,
        "the full drain is FIFO from the oldest event"
    );
    assert_eq!(device.iotlb().generation(), THREE_GENERATIONS);
    device
        .unmap_iova(blocked_iova)
        .expect("the unmap succeeds after the drain");
    assert_eq!(device.iotlb().pending_count(), ONE_PENDING);
    assert_eq!(device.translate(blocked_iova), Err(VmmError::NotMapped));
}
