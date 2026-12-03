// CEP:FILE: source/kernel/civ-vmm/tests/iommu/translate_matrix.rs
// CEP:WHAT: The translate fail-closed matrix (MEM-c19) as one module of the iommu test target: ungranted space refuses across the whole address space, window interiors translate to themselves, revoked windows fail closed, and structurally impossible entries classify.
// CEP:WHY: Standards 61.1 and 61.4; see the target root main.rs for the shared conventions.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI.
// CEP:ASSUMES: Host test target; see scaffold.rs.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm --test iommu.

//! The translate fail-closed matrix (MEM-c19).

use super::scaffold::*;
use civ_vmm::dma::DmaWindow;
use civ_vmm::entry::TABLE_FRAME_BYTES;
use civ_vmm::error::VmmError;
use civ_vmm::iotlb::IotlbEventKind;

#[test]
// CEP:ID: MEM-c19
// CEP:WHAT: Exercises the translate fail-closed matrix: ungranted refusals at the 0, first, N-1, N, and MAX boundaries and the total query's None answers, the covering-leaf offset contract, the window identity boundaries (base, base plus one, the last page, the first address past the end, and the page below the base), revoked windows failing closed, coexistence of a leaf grant and a window grant, and the permission bits of both grant classes.
// CEP:WHY: design.md 4.5 no unauthorized DMA access: translate is the enforcement point of the device translation boundary, so the refusal set (every ungranted address, including the boundary and MAX classes) and the exact grant answers (leaf page bases at any in-page offset, window identity page bases) must be pinned (standards 61.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the standard eight-table arena.
// CEP:COST: O(1) per probe.
// CEP:EVIDENCE: cargo test -p civ-vmm test_translate_fail_closed_matrix; Kani harnesses proof_translate_fail_closed_outside_grants, proof_translate_covering_leaf_offset, and proof_revoked_window_fails_closed.
fn test_translate_fail_closed_matrix() {
    let mut device = build_device(TEST_TABLES);
    assert_eq!(device.translate(0), Err(VmmError::NotMapped));
    assert_eq!(device.translate(IOVA_PAGE), Err(VmmError::NotMapped));
    assert_eq!(
        device.translate(IOVA_NON_CANONICAL),
        Err(VmmError::NonCanonical)
    );
    assert_eq!(
        device.translate(u64::MAX),
        Err(VmmError::NotMapped),
        "the address-space top is ungranted and fails closed"
    );
    assert_eq!(device.query_iova(IOVA_PAGE), None);
    assert_eq!(device.query_iova(IOVA_NON_CANONICAL), None);
    assert_eq!(device.query_iova(u64::MAX), None);

    // The covering-leaf contract: any in-page offset answers the leaf's
    // page base and the exact permission bits.
    device
        .map_iova(IOVA_PAGE, PA_4K, RW_PERM)
        .expect("read-write leaf");
    device
        .map_iova(IOVA_PAGE_NEXT, PA_4K + TABLE_FRAME_BYTES, RO_PERM)
        .expect("read-only leaf");
    assert_eq!(device.translate(IOVA_PAGE), Ok((PA_4K, RW_PERM)));
    assert_eq!(
        device.translate(IOVA_PAGE | IN_PAGE_LAST),
        Ok((PA_4K, RW_PERM)),
        "the last in-page offset resolves to the same leaf"
    );
    assert_eq!(
        device.translate(IOVA_PAGE + IN_PAGE_LAST),
        Ok((PA_4K, RW_PERM))
    );
    assert_eq!(
        device.translate(IOVA_PAGE_NEXT),
        Ok((PA_4K + TABLE_FRAME_BYTES, RO_PERM)),
        "the read-only leaf reports its permission bits"
    );
    assert_eq!(
        device.translate(IOVA_PAGE_NEXT + 1),
        Ok((PA_4K + TABLE_FRAME_BYTES, RO_PERM))
    );

    // Window identity boundaries: 0, 1, N-1, N, and the page below.
    device
        .map_dma_window(WINDOW_BASE, WINDOW_LENGTH, RO_PERM)
        .expect("read-only window");
    assert_eq!(device.translate(WINDOW_BASE), Ok((WINDOW_BASE, RO_PERM)));
    assert_eq!(
        device.translate(WINDOW_BASE + 1),
        Ok((WINDOW_BASE, RO_PERM)),
        "the first interior byte resolves to the base page"
    );
    assert_eq!(
        device.translate(WINDOW_BASE + TABLE_FRAME_BYTES),
        Ok((WINDOW_BASE + TABLE_FRAME_BYTES, RO_PERM))
    );
    assert_eq!(
        device.translate(WINDOW_END - 1),
        Ok((WINDOW_END - TABLE_FRAME_BYTES, RO_PERM)),
        "the last byte resolves to the last page"
    );
    assert_eq!(
        device.translate(WINDOW_END),
        Err(VmmError::NotMapped),
        "the first address past the window is ungranted"
    );
    assert_eq!(
        device.translate(WINDOW_BASE - 1),
        Err(VmmError::NotMapped),
        "the page below the window is ungranted"
    );
    assert_eq!(
        device.translate(WINDOW_BASE - TABLE_FRAME_BYTES),
        Err(VmmError::NotMapped)
    );
    // The leaf grants coexist with the window grant and translate through
    // their own source.
    assert_eq!(device.translate(IOVA_PAGE), Ok((PA_4K, RW_PERM)));

    // A revoked window cannot be reused for a new transfer.
    let revoked = device
        .unmap_dma_window(WINDOW_BASE)
        .expect("revoke the window");
    assert_eq!(
        revoked,
        DmaWindow {
            base: WINDOW_BASE,
            length: WINDOW_LENGTH,
            permissions: RO_PERM,
        }
    );
    assert_eq!(
        device.translate(WINDOW_BASE),
        Err(VmmError::NotMapped),
        "a revoked window fails closed"
    );
    assert_eq!(device.translate(WINDOW_END - 1), Err(VmmError::NotMapped));
    assert_eq!(device.query_iova(WINDOW_BASE), None);
    assert_eq!(
        device.translate(IOVA_PAGE),
        Ok((PA_4K, RW_PERM)),
        "the leaf grants survive the window revocation"
    );
    let mut events = drain_buffer();
    assert_eq!(device.drain_iotlb(&mut events), Ok(ONE_PENDING));
    assert_eq!(events[FIRST_EVENT].iova, WINDOW_BASE);
    assert_eq!(events[FIRST_EVENT].kind, IotlbEventKind::DmaWindowRevoked);
}
