// CEP:FILE: source/kernel/civ-vmm/tests/iommu/iova_matrix.rs
// CEP:WHAT: The device mapping matrix (MEM-c18) as one module of the iommu test target: the argument refusals, the pool-exclusion family, the boundary grants across four top-level chains, the double-map and rollback byte-comparisons, and the unmap round trip.
// CEP:WHY: Standards 61.1 and 61.4 require the worst-case-dominant coverage of the device mapping surface; see the target root main.rs for the shared conventions.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI.
// CEP:ASSUMES: Host test target; see scaffold.rs.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm --test iommu.

//! The device mapping matrix (MEM-c18).

use super::scaffold::*;
use civ_vmm::entry::TABLE_FRAME_BYTES;
use civ_vmm::error::VmmError;
use civ_vmm::iommu::DeviceSpace;
use civ_vmm::levels::PageLevels;

#[test]
// CEP:ID: MEM-c18
// CEP:WHAT: Exercises the device mapping matrix: the mode-validated constructor refusing the Five mode, the map_iova argument-refusal ladder (permission combinations, non-canonical and misaligned device addresses, misaligned, overflowing, pool-aliased, and boundary physical addresses) each with byte-equality transactionality, the double-map refusal, arena-exhaustion rollback, the map/unmap round trip with accounting and exact permission returns, and the window-confusion refusals on both map and unmap.
// CEP:WHY: design.md 4.5 no unauthorized DMA access and design.md 5.4.1 (drivers must not create arbitrary physical-memory access): the argument gate is the only place an untrusted device mapping request can be stopped, so every refusal classification and its byte-identical failure path must be pinned (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the standard eight-table arena plus a dedicated three-table arena for the exhaustion scenario.
// CEP:COST: O(words) snapshot comparisons per refusal.
// CEP:EVIDENCE: cargo test -p civ-vmm test_iova_mapping_matrix; results recorded in verification/evidence/test-run.log.
fn test_iova_mapping_matrix() {
    let mut device = build_device(TEST_TABLES);
    let baseline = device.arena().allocated_count();
    assert_eq!(baseline, ROOT_ALLOCATED);
    assert_eq!(device.window_count(), 0);
    assert_eq!(device.iotlb().pending_count(), 0);
    assert_eq!(
        DeviceSpace::new_with_levels(build_arena(TEST_TABLES), PageLevels::Five).unwrap_err(),
        VmmError::InvalidArgument,
        "the IOMMU model supports only the 4-level mode"
    );
    assert!(
        DeviceSpace::new_with_levels(build_arena(TEST_TABLES), PageLevels::Four).is_ok(),
        "the 4-level mode is the adopted IOMMU mode"
    );

    let before = snapshot(&device);
    assert_eq!(
        device.map_iova(IOVA_PAGE, PA_4K, WO_PERM).unwrap_err(),
        VmmError::InvalidDmaPermission,
        "a write-only grant is unencodable and must be refused"
    );
    assert_eq!(
        device.map_iova(IOVA_PAGE, PA_4K, EMPTY_PERM).unwrap_err(),
        VmmError::InvalidDmaPermission,
        "an empty grant must be refused"
    );
    assert_eq!(
        device
            .map_iova(IOVA_NON_CANONICAL, PA_4K, RW_PERM)
            .unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        device
            .map_iova(IOVA_MISALIGNED, PA_4K, RW_PERM)
            .unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        device
            .map_iova(IOVA_PAGE, PA_MISALIGNED, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidAddress
    );
    assert_eq!(
        device
            .map_iova(IOVA_PAGE, PA_OVERFLOW, RW_PERM)
            .unwrap_err(),
        VmmError::InvalidAddress,
        "a beyond-52-bit physical address must be refused"
    );
    assert_eq!(
        device.map_iova(IOVA_PAGE, PA_IN_POOL, RW_PERM).unwrap_err(),
        VmmError::PaInPool,
        "a page-table frame must not become a device target"
    );
    assert_eq!(
        device.map_iova(IOVA_PAGE, 0, RW_PERM).unwrap_err(),
        VmmError::PaInPool,
        "the root frame is inside the pool"
    );
    assert_eq!(snapshot(&device), before, "refused maps write nothing");
    assert_eq!(device.arena().allocated_count(), baseline);
    assert_eq!(device.iotlb().pending_count(), 0);

    // The boundary grants: device address 0, the last low-canonical page,
    // the upper canonical half, and the pool-limit and window-top
    // physical boundaries.
    device
        .map_iova(0, PA_POOL_LIMIT, RW_PERM)
        .expect("device page 0 above the pool must map");
    device
        .map_iova(IOVA_LAST_LOW, PA_4K, RO_PERM)
        .expect("the last low-canonical page must map");
    device
        .map_iova(IOVA_UPPER, PA_4K, RW_PERM)
        .expect("an upper-half device page maps through the tables");
    device
        .map_iova(IOVA_PAGE_NEXT, PA_WINDOW_TOP, RW_PERM)
        .expect("the top encodable physical page must map");
    assert_eq!(
        device.arena().allocated_count(),
        baseline + 3 * FRESH_4K_TABLES,
        "the boundary pages span three distinct chains; the fourth page shares the first chain's page table"
    );
    assert_eq!(device.translate(IOVA_LAST_LOW), Ok((PA_4K, RO_PERM)));
    assert_eq!(device.translate(IOVA_UPPER), Ok((PA_4K, RW_PERM)));
    assert_eq!(
        device.translate(IOVA_PAGE_NEXT),
        Ok((PA_WINDOW_TOP, RW_PERM))
    );
    let mut events = drain_buffer();
    assert_eq!(device.drain_iotlb(&mut events), Ok(0));
    for page in [0, IOVA_LAST_LOW, IOVA_UPPER, IOVA_PAGE_NEXT] {
        let unmapped = device.unmap_iova(page).expect("boundary unmap");
        let expected_pa = if page == 0 {
            PA_POOL_LIMIT
        } else if page == IOVA_PAGE_NEXT {
            PA_WINDOW_TOP
        } else {
            PA_4K
        };
        let expected_perm = if page == IOVA_LAST_LOW {
            RO_PERM
        } else {
            RW_PERM
        };
        assert_eq!(unmapped, (expected_pa, expected_perm));
    }
    assert_eq!(
        device.arena().allocated_count(),
        baseline,
        "the boundary round trip releases every intermediate"
    );
    assert_eq!(device.iotlb().pending_count(), 4);

    // The map/unmap round trip with exact permission returns.
    device
        .map_iova(IOVA_PAGE, PA_4K, RW_PERM)
        .expect("fresh device map must succeed");
    assert_eq!(device.translate(IOVA_PAGE), Ok((PA_4K, RW_PERM)));
    assert_eq!(device.query_iova(IOVA_PAGE), Some((PA_4K, RW_PERM)));
    assert_eq!(device.arena().allocated_count(), baseline + FRESH_4K_TABLES);
    let before = snapshot(&device);
    assert_eq!(
        device
            .map_iova(IOVA_PAGE, PA_4K + TABLE_FRAME_BYTES, RO_PERM)
            .unwrap_err(),
        VmmError::DoubleMap,
        "mapping over a present device leaf must be refused"
    );
    assert_eq!(snapshot(&device), before, "a refused map writes nothing");
    assert_eq!(
        device.unmap_iova(IOVA_PAGE_NEXT).unwrap_err(),
        VmmError::NotMapped,
        "unmap of an absent device page is classified"
    );
    assert_eq!(
        device.unmap_iova(IOVA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        device.unmap_iova(IOVA_MISALIGNED).unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        device.iotlb().pending_count(),
        4,
        "failed unmaps queue nothing"
    );

    let unmapped = device.unmap_iova(IOVA_PAGE).expect("device unmap");
    assert_eq!(unmapped, (PA_4K, RW_PERM));
    assert_eq!(device.translate(IOVA_PAGE), Err(VmmError::NotMapped));
    assert_eq!(
        device.arena().allocated_count(),
        baseline,
        "unmap releases every empty intermediate"
    );
    assert_eq!(device.iotlb().pending_count(), 5);

    // Arena exhaustion mid-walk rolls back every fresh table.
    let mut small = build_device(EXHAUST_4K_TABLES);
    let small_before = snapshot(&small);
    assert_eq!(
        small.map_iova(IOVA_PAGE, PA_4K, RW_PERM).unwrap_err(),
        VmmError::ArenaExhausted,
        "a walk deeper than the free tables must exhaust"
    );
    assert_eq!(
        snapshot(&small),
        small_before,
        "an exhausted device map rolls back every fresh table"
    );
    assert_eq!(small.arena().allocated_count(), ROOT_ALLOCATED);
    assert_eq!(small.translate(IOVA_PAGE), Err(VmmError::NotMapped));

    // Window confusion: a page inside a granted window is the window's
    // range, not a page slot.
    device
        .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, RW_PERM)
        .expect("window grant for the confusion family");
    let confused = snapshot(&device);
    assert_eq!(
        device.map_iova(WINDOW_BASE, PA_4K, RW_PERM).unwrap_err(),
        VmmError::Overlap,
        "a device page must not hide under a window"
    );
    assert_eq!(
        snapshot(&device),
        confused,
        "the refused map writes nothing"
    );
    assert_eq!(
        device.unmap_iova(WINDOW_BASE).unwrap_err(),
        VmmError::GranularityMismatch,
        "a page unmap under a window names the coarser grant class"
    );
    assert_eq!(
        device.translate(WINDOW_BASE),
        Ok((WINDOW_BASE, RW_PERM)),
        "the window still translates after the refusals"
    );
}
