// CEP:FILE: source/kernel/civ-vmm/tests/iommu/window_matrix.rs
// CEP:WHAT: The DMA window matrix (MEM-c20) as one module of the iommu test target: argument validation, the overlap families, the bidirectional window-over-page conflict scan, the registry capacity boundary, revocation handles, and the ring-full abort keeping the window granted.
// CEP:WHY: Standards 61.1 and 61.4; see the target root main.rs for the shared conventions.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI.
// CEP:ASSUMES: Host test target; see scaffold.rs.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm --test iommu.

//! The DMA window matrix (MEM-c20).

use super::scaffold::*;
use civ_vmm::dma::{DmaWindow, MAX_DMA_WINDOWS};
use civ_vmm::entry::TABLE_FRAME_BYTES;
use civ_vmm::error::VmmError;
use civ_vmm::iotlb::{IotlbEventKind, IOTLB_RING_CAPACITY};

#[test]
// CEP:ID: MEM-c20
// CEP:WHAT: Exercises the DMA window matrix: the grant validation ladder (permission combinations, zero and not-whole-page lengths, misaligned and non-canonical and upper-half and extent-overflowing bases, the low-half boundary at exactly the limit and one page past it, pool-aliased bases at the pool boundary) each with transactional witnesses, the window-over-window overlap refusals with the adjacency boundary, the window-over-page conflict scan, the registry capacity at N-1, N, and N plus one, the revocation refusals (absent, interior, misaligned, non-canonical, double), the revocation round trip with the exact record, and the ring-full revocation abort that keeps the window granted until a drain.
// CEP:WHY: design.md 4.5 no unauthorized DMA access and design.md 5.4.1 (the explicit bounded grant) and 5.4.3 (a revoked mapping cannot be reused; invalidation precedes completion): the grant ladder, the exclusivity refusals, the capacity boundary, and the pre-mutation revocation ordering are the properties that make the window registry an authority rather than a cache (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the standard eight-table arena (pool limit 0x8000, below every window base).
// CEP:COST: O(words) snapshot comparisons per refusal; O(pages) grant probes.
// CEP:EVIDENCE: cargo test -p civ-vmm test_dma_window_matrix; Kani harnesses proof_dma_window_revocation_transactional, proof_window_grant_fail_closed, proof_window_grant_overlap_refused, and proof_map_iova_under_window_refused.
fn test_dma_window_matrix() {
    let mut device = build_device(TEST_TABLES);
    let before = snapshot(&device);

    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, WO_PERM)
            .unwrap_err(),
        VmmError::InvalidDmaPermission
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, EMPTY_PERM)
            .unwrap_err(),
        VmmError::InvalidDmaPermission
    );
    assert_eq!(
        device.map_dma_window(WINDOW_BASE, 0, RW_PERM).unwrap_err(),
        VmmError::InvalidArgument,
        "a zero-page grant is vacuous"
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, TABLE_FRAME_BYTES + 1, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidArgument,
        "a not-whole-page length must be refused"
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, WINDOW_LENGTH - 1, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidArgument
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE + BASE_MISALIGN, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        device
            .map_dma_window(IOVA_NON_CANONICAL, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        device
            .map_dma_window(IOVA_UPPER, TWO_PAGES, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidAddress,
        "an upper-half identity window has unencodable targets"
    );
    assert_eq!(
        device
            .map_dma_window(IOVA_MAX_ALIGNED, TWO_PAGES, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidAddress,
        "an extent that would wrap is unrepresentable"
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_SPILL_BASE, THREE_PAGES, RW_PERM)
            .unwrap_err(),
        VmmError::NonCanonical,
        "a window crossing the low canonical half is refused"
    );
    assert_eq!(
        device.map_dma_window(0, ONE_PAGE, RW_PERM).unwrap_err(),
        VmmError::PaInPool,
        "a window over the pool aliases control frames"
    );
    assert_eq!(
        device
            .map_dma_window(PA_IN_POOL, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::PaInPool
    );
    assert_eq!(
        device
            .map_dma_window(u64::MAX, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::Unaligned,
        "the top of the address space is not page aligned"
    );
    for err in [
        device.map_dma_window(WINDOW_BASE, WINDOW_LENGTH, WO_PERM),
        device.map_dma_window(WINDOW_BASE, 0, RW_PERM),
        device.map_dma_window(WINDOW_BASE + BASE_MISALIGN, ONE_PAGE, RW_PERM),
        device.map_dma_window(IOVA_NON_CANONICAL, ONE_PAGE, RW_PERM),
        device.map_dma_window(IOVA_UPPER, TWO_PAGES, RW_PERM),
        device.map_dma_window(WINDOW_SPILL_BASE, THREE_PAGES, RW_PERM),
        device.map_dma_window(0, ONE_PAGE, RW_PERM),
    ] {
        assert!(err.is_err());
    }
    assert_eq!(snapshot(&device), before, "refused grants write nothing");
    assert_eq!(device.window_count(), 0);
    assert_eq!(device.iotlb().pending_count(), 0);

    // The boundary grants: the pool limit itself, one page, and the
    // window whose end is exactly the low-half limit.
    device
        .map_dma_window(PA_POOL_LIMIT, ONE_PAGE, RW_PERM)
        .expect("the pool limit is the first valid window base");
    device
        .map_dma_window(WINDOW_BASE, ONE_PAGE, RW_PERM)
        .expect("a one-page window is the smallest grant");
    device
        .map_dma_window(WINDOW_SPILL_BASE, TWO_PAGES, RW_PERM)
        .expect("a window ending exactly at the low-half limit is legal");
    assert_eq!(device.window_count(), 3);
    assert_eq!(
        device.translate(WINDOW_SPILL_BASE + ONE_PAGE - 1),
        Ok((WINDOW_SPILL_BASE, RW_PERM)),
        "the last page of the boundary window translates"
    );
    let mut events = drain_buffer();
    for base in [PA_POOL_LIMIT, WINDOW_BASE, WINDOW_SPILL_BASE] {
        assert_eq!(
            device.unmap_dma_window(base).map(|window| window.base),
            Ok(base)
        );
    }
    assert_eq!(device.drain_iotlb(&mut events), Ok(3));
    assert_eq!(device.window_count(), 0);

    // Overlap refusals and the adjacency boundary.
    device
        .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, RW_PERM)
        .expect("the primary window");
    let overlap_state = snapshot(&device);
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::Overlap,
        "a grant at the same base overlaps"
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE + ONE_PAGE, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::Overlap,
        "a grant inside the window overlaps"
    );
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE - ONE_PAGE, TWO_PAGES, RW_PERM)
            .unwrap_err(),
        VmmError::Overlap,
        "a grant spanning the window's base overlaps"
    );
    assert_eq!(
        snapshot(&device),
        overlap_state,
        "refused grants write nothing"
    );
    assert_eq!(device.window_count(), 1);
    device
        .map_dma_window(WINDOW_END, ONE_PAGE, RW_PERM)
        .expect("a grant adjacent above the window does not overlap");
    device
        .map_dma_window(WINDOW_BASE - ONE_PAGE, ONE_PAGE, RW_PERM)
        .expect("a grant adjacent below the window does not overlap");
    assert_eq!(device.window_count(), 3);
    for base in [WINDOW_END, WINDOW_BASE - ONE_PAGE] {
        device
            .unmap_dma_window(base)
            .expect("revoke the adjacent grants");
    }
    assert_eq!(device.drain_iotlb(&mut events), Ok(TWO_PENDING));

    // Free the original window's range so the conflict scan maps a page
    // into a range no window covers.
    device
        .unmap_dma_window(WINDOW_BASE)
        .expect("revoke the original window to free its range");
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));

    // The window-over-page conflict scan.
    device
        .map_iova(WINDOW_BASE + TWO_PAGES, PA_4K, RW_PERM)
        .expect("a device page inside the future window range");
    assert_eq!(
        device
            .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, RW_PERM)
            .unwrap_err(),
        VmmError::Overlap,
        "a window must not hide an occupied device page"
    );
    assert_eq!(device.window_count(), 0);
    assert_eq!(
        device.translate(WINDOW_BASE + TWO_PAGES),
        Ok((PA_4K, RW_PERM)),
        "the occupied page is intact"
    );
    let page_unmapped = device
        .unmap_iova(WINDOW_BASE + TWO_PAGES)
        .expect("unmap the conflicting page");
    assert_eq!(page_unmapped, (PA_4K, RW_PERM));
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));
    device
        .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, RW_PERM)
        .expect("the window grants over the now-free range");

    // Revocation refusals.
    let revocation_state = snapshot(&device);
    assert_eq!(
        device.unmap_dma_window(WINDOW_BASE + ONE_PAGE).unwrap_err(),
        VmmError::DmaWindowAbsent,
        "an interior base is not a revocation handle"
    );
    assert_eq!(
        device.unmap_dma_window(WINDOW_ALT_BASE).unwrap_err(),
        VmmError::DmaWindowAbsent,
        "an unknown base is not a revocation handle"
    );
    assert_eq!(
        device
            .unmap_dma_window(WINDOW_BASE + BASE_MISALIGN)
            .unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        device.unmap_dma_window(IOVA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(snapshot(&device), revocation_state);
    assert_eq!(device.iotlb().pending_count(), 0);

    // The revocation round trip returns the exact record.
    let revoked = device
        .unmap_dma_window(WINDOW_BASE)
        .expect("revoke the primary window");
    assert_eq!(
        revoked,
        DmaWindow {
            base: WINDOW_BASE,
            length: WINDOW_LENGTH,
            permissions: RW_PERM,
        }
    );
    assert_eq!(device.window_count(), 0);
    assert_eq!(
        device.unmap_dma_window(WINDOW_BASE).unwrap_err(),
        VmmError::DmaWindowAbsent,
        "a revoked window cannot be revoked again"
    );
    assert_eq!(device.iotlb().pending_count(), ONE_PENDING);
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));
    assert_eq!(events[FIRST_EVENT].iova, WINDOW_BASE);
    assert_eq!(events[FIRST_EVENT].kind, IotlbEventKind::DmaWindowRevoked);

    // The registry capacity boundary: N minus one, N, and N plus one.
    for step in 0..MAX_DMA_WINDOWS {
        let base = WINDOW_ALT_BASE + (step as u64) * CAPACITY_STRIDE;
        device
            .map_dma_window(base, ONE_PAGE, RW_PERM)
            .expect("capacity window");
    }
    assert_eq!(device.window_count(), MAX_DMA_WINDOWS);
    let capacity_state = snapshot(&device);
    let overflow_base = WINDOW_ALT_BASE + (MAX_DMA_WINDOWS as u64) * CAPACITY_STRIDE;
    assert_eq!(
        device
            .map_dma_window(overflow_base, ONE_PAGE, RW_PERM)
            .unwrap_err(),
        VmmError::DmaWindowTableFull,
        "the registry is a fixed-capacity structure"
    );
    assert_eq!(snapshot(&device), capacity_state);
    assert_eq!(device.window_count(), MAX_DMA_WINDOWS);
    let last_base = WINDOW_ALT_BASE + (LAST_REGISTRY_SLOT as u64) * CAPACITY_STRIDE;
    device
        .unmap_dma_window(last_base)
        .expect("revoke one window");
    assert_eq!(device.window_count(), LAST_REGISTRY_SLOT);
    device
        .map_dma_window(overflow_base, ONE_PAGE, RW_PERM)
        .expect("the freed slot is grantable again");
    assert_eq!(device.window_count(), MAX_DMA_WINDOWS);
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));

    // Free one registry slot for the ring-full section's grant (the
    // capacity section leaves the registry full).
    device
        .unmap_dma_window(WINDOW_ALT_BASE)
        .expect("revoke one capacity window for registry room");
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));

    // The ring-full revocation abort keeps the window granted.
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
    device
        .map_dma_window(WINDOW_BASE, ONE_PAGE, RW_PERM)
        .expect("a grant queues nothing even on a full ring");
    let full_state = snapshot(&device);
    assert_eq!(
        device.unmap_dma_window(WINDOW_BASE).unwrap_err(),
        VmmError::IotlbFull,
        "a full device ring must abort the revocation"
    );
    assert_eq!(
        device.window_count(),
        MAX_DMA_WINDOWS,
        "the window stays granted and the aborted revocation changes no registry entry"
    );
    assert_eq!(
        device.translate(WINDOW_BASE),
        Ok((WINDOW_BASE, RW_PERM)),
        "the granted window still translates"
    );
    assert_eq!(snapshot(&device), full_state);
    assert_eq!(device.iotlb().pending_count(), IOTLB_RING_CAPACITY);
    assert_eq!(device.drain_iotlb(&mut events), Ok(IOTLB_RING_CAPACITY));
    assert!(
        device.unmap_dma_window(WINDOW_BASE).is_ok(),
        "the revocation succeeds after the drain"
    );
    assert_eq!(device.window_count(), LAST_REGISTRY_SLOT);
    assert_eq!(device.iotlb().pending_count(), ONE_PENDING);
}
