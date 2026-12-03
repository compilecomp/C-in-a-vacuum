// CEP:FILE: source/kernel/civ-vmm/tests/regression/vmm_walk_negative_matrix.rs
// CEP:WHAT: Part two of the 50-test regression matrix for the walk_covering deepest-level classification defect found in the wave-4 restoration: the 20 near-miss negative tests, inputs that look like the trigger (a dormant or absent leaf probed through query, protect, map, unmap, split, or coalesce) but must still classify as the typed refusals they always were.
// CEP:WHY: Standards 61.3 (the 50-test rule) requires the negative family so the fix cannot silently widen: the fixed locator must locate dormant leaves but must keep refusing non-canonical and misaligned addresses, absent targets, structurally impossible walks (descending through a dormant leaf), the dormant double-map, and the non-uniform coalesce, and it must not over-report after an unmap (the mirror of the original under-reporting defect).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; the scaffolding module supplies the shared constants and builders.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: misaligned and non-canonical probes, cross-granularity walks into dormant leaves, and dormant-slot replacement attempts.
// CEP:TEST-CLASS: Regression Matrix
// CEP:TEST-TARGET: civ-vmm walk_covering deepest-level leaf classification (the query and protect paths) and the walk engines that must keep refusing the near-miss inputs
// CEP:TEST-QUOTA: 20 of the 50 tests for the walk_covering ordering defect fixed in src/walk.rs (the near-miss negative family; the exact trigger, 5 boundary, 10 type/size, and 14 context tests are in vmm_walk_geometry_matrix.rs; standards 61.3).
// CEP:TEST-DISTRIBUTION: fully worst-case and adversarial (every test asserts a typed refusal or a non-report); no happy paths.
// CEP:TEST-SCALING: every new walk-geometry failure mode adds its own matrix (standards 61.3).
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.

//! Regression matrix part two: the near-miss negatives.

use crate::scaffold::{
    drain_buffer, space, FRAME_BYTES, MIDDLE_CHILD, MIS_2M, MIS_4K, NON_CANONICAL, PA_1G, PA_2M,
    PA_4K, PRESENT_FLAGS, REPLACEMENT, ROOT_ALLOCATED, TABLE_SLOTS, TEST_TABLES, TRANSITION, VA_1G,
    VA_2M, VA_4K, VA_5L_4K,
};
use civ_vmm::error::VmmError;

#[test]
// CEP:WHAT: Negative: a truly absent canonical address answers None.
// CEP:WHY: Standards 61.3 near-miss coverage; absence must stay None, the class the pre-fix defect hid the dormant leaf behind.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_query_absent_none.
fn negative_query_absent_none() {
    let subject = space(TEST_TABLES);
    assert_eq!(subject.query(VA_4K), None);
}

#[test]
// CEP:WHAT: Negative: a non-canonical address answers None even when a dormant leaf exists elsewhere.
// CEP:WHY: Standards 61.3 near-miss coverage; the canonicality gate stays ahead of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_query_non_canonical_none.
fn negative_query_non_canonical_none() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(NON_CANONICAL), None);
}

#[test]
// CEP:WHAT: Negative: a 4-level space answers None for a 57-bit-canonical-only address.
// CEP:WHY: Standards 61.3 near-miss coverage; the per-mode canonicality rule stays ahead of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_query_five_level_only_none.
fn negative_query_five_level_only_none() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_5L_4K), None);
}

#[test]
// CEP:WHAT: Negative: protect of an absent page is NotMapped, not a walk into a phantom leaf.
// CEP:WHY: Standards 61.3 near-miss coverage; the locator must not fabricate a leaf for the permission manager.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_absent_not_mapped.
fn negative_protect_absent_not_mapped() {
    let mut subject = space(TEST_TABLES);
    assert_eq!(
        subject.protect(VA_4K, REPLACEMENT).unwrap_err(),
        VmmError::NotMapped
    );
}

#[test]
// CEP:WHAT: Negative: protect of a non-canonical address is the mode's typed refusal.
// CEP:WHY: Standards 61.3 near-miss coverage; argument validation stays ahead of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_non_canonical.
fn negative_protect_non_canonical() {
    let mut subject = space(TEST_TABLES);
    assert_eq!(
        subject.protect(NON_CANONICAL, REPLACEMENT).unwrap_err(),
        VmmError::NonCanonical
    );
}

#[test]
// CEP:WHAT: Negative: protect of a misaligned address is Unaligned.
// CEP:WHY: Standards 61.3 near-miss coverage; alignment validation stays ahead of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_misaligned_unaligned.
fn negative_protect_misaligned_unaligned() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(
        subject
            .protect(VA_4K + MIS_4K - 1, REPLACEMENT)
            .unwrap_err(),
        VmmError::Unaligned
    );
}

#[test]
// CEP:WHAT: Negative: protect with dirty-without-accessed flags is InvalidFlags.
// CEP:WHY: Standards 61.3 near-miss coverage; the minting gate refuses the impossible combination.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_dirty_without_accessed.
fn negative_protect_dirty_without_accessed() {
    let mut dirty = REPLACEMENT;
    dirty.accessed = false;
    dirty.dirty = true;
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(
        subject.protect(VA_4K, dirty).unwrap_err(),
        VmmError::InvalidFlags
    );
}

#[test]
// CEP:WHAT: Negative: protect with a large_page argument flag is InvalidFlags.
// CEP:WHY: Standards 61.3 near-miss coverage; the granularity is structural and never a permission argument.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_large_page_argument.
fn negative_protect_large_page_argument() {
    let mut structural = REPLACEMENT;
    structural.large_page = true;
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(
        subject.protect(VA_4K, structural).unwrap_err(),
        VmmError::InvalidFlags
    );
}

#[test]
// CEP:WHAT: Negative: protecting an interior page of a transition 2 MiB leaf is GranularityMismatch.
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant leaf still names the whole leaf.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_interior_transition_2m.
fn negative_protect_interior_transition_2m() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    assert_eq!(
        subject
            .protect(VA_2M + MIDDLE_CHILD * FRAME_BYTES, REPLACEMENT)
            .unwrap_err(),
        VmmError::GranularityMismatch
    );
}

#[test]
// CEP:WHAT: Negative: protecting an interior 2 MiB page of a transition 1 GiB leaf is GranularityMismatch.
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant huge leaf still names the whole leaf.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_protect_interior_transition_1g.
fn negative_protect_interior_transition_1g() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    assert_eq!(
        subject.protect(VA_1G + MIS_2M, REPLACEMENT).unwrap_err(),
        VmmError::GranularityMismatch
    );
}

#[test]
// CEP:WHAT: Negative: unmap of an absent page is NotMapped.
// CEP:WHY: Standards 61.3 near-miss coverage; the unmapper and the locator must agree on absence.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_unmap_absent_not_mapped.
fn negative_unmap_absent_not_mapped() {
    let mut subject = space(TEST_TABLES);
    assert_eq!(subject.unmap_4k(VA_4K).unwrap_err(), VmmError::NotMapped);
}

#[test]
// CEP:WHAT: Negative: a 4 KiB map into a transition 2 MiB leaf is InvalidEntry (the walk refuses to descend through a dormant leaf).
// CEP:WHY: Standards 61.3 near-miss coverage; the fixed locator must not loosen the mutating walk's structurally-impossible classification.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_map_4k_into_transition_2m_leaf.
fn negative_map_4k_into_transition_2m_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    assert_eq!(
        subject
            .map_4k(VA_2M + MIDDLE_CHILD * FRAME_BYTES, PA_4K, PRESENT_FLAGS)
            .unwrap_err(),
        VmmError::InvalidEntry
    );
}

#[test]
// CEP:WHAT: Negative: a 4 KiB unmap into a transition 2 MiB leaf is InvalidEntry.
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant leaf blocks deeper walks from both mutating surfaces.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_unmap_4k_into_transition_2m_leaf.
fn negative_unmap_4k_into_transition_2m_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    assert_eq!(
        subject
            .unmap_4k(VA_2M + MIDDLE_CHILD * FRAME_BYTES)
            .unwrap_err(),
        VmmError::InvalidEntry
    );
}

#[test]
// CEP:WHAT: Negative: a 2 MiB map under a transition 1 GiB leaf is InvalidEntry (the walk refuses to descend through a dormant huge leaf, the pinned 2 MiB precedent).
// CEP:WHY: Standards 61.3 near-miss coverage; a dormant huge leaf blocks deeper walks exactly like a dormant 2 MiB leaf (tests/vmm_mapping_tests.rs MEM-c05).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_map_2m_under_transition_1g_leaf.
fn negative_map_2m_under_transition_1g_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    assert_eq!(
        subject
            .map_2m(VA_1G + MIS_2M, PA_2M, PRESENT_FLAGS)
            .unwrap_err(),
        VmmError::InvalidEntry
    );
}

#[test]
// CEP:WHAT: Negative: a 2 MiB unmap under a transition 1 GiB leaf is InvalidEntry (the walk refuses to descend through the dormant huge leaf).
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant huge leaf blocks deeper walks from the unmapper too.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_unmap_2m_under_transition_1g_leaf.
fn negative_unmap_2m_under_transition_1g_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    assert_eq!(
        subject.unmap_2m(VA_1G + MIS_2M).unwrap_err(),
        VmmError::InvalidEntry
    );
}

#[test]
// CEP:WHAT: Negative: a 4 KiB map under a transition 1 GiB leaf is InvalidEntry (the walk refuses to descend through the dormant huge leaf).
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant huge leaf covers the finest class too, as a structural refusal.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_map_4k_under_transition_1g_leaf.
fn negative_map_4k_under_transition_1g_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    assert_eq!(
        subject
            .map_4k(VA_1G + MIS_4K, PA_4K, PRESENT_FLAGS)
            .unwrap_err(),
        VmmError::InvalidEntry
    );
}

#[test]
// CEP:WHAT: Negative: a transition-flag map over a present leaf is DoubleMap (a dormant encoding cannot replace a live mapping).
// CEP:WHY: Standards 61.3 near-miss coverage; the occupancy rule is total over encodings.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_map_transition_over_present_double_map.
fn negative_map_transition_over_present_double_map() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, PRESENT_FLAGS).unwrap();
    assert_eq!(
        subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap_err(),
        VmmError::DoubleMap
    );
    assert_eq!(subject.query(VA_4K), Some((PA_4K, PRESENT_FLAGS)));
}

#[test]
// CEP:WHAT: Negative: a range mixing present and transition pages is NotCoalescible (uniformity is exact flag equality).
// CEP:WHY: Standards 61.3 near-miss coverage; the promotion precondition does not loosen with the locator fix.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_coalesce_mixed_present_transition.
fn negative_coalesce_mixed_present_transition() {
    let mut subject = space(TEST_TABLES);
    for child in 0..TABLE_SLOTS {
        let flags = if child == MIDDLE_CHILD {
            PRESENT_FLAGS
        } else {
            TRANSITION
        };
        subject
            .map_4k(VA_2M + child * FRAME_BYTES, PA_2M, flags)
            .unwrap();
    }
    assert_eq!(
        subject.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible
    );
}

#[test]
// CEP:WHAT: Negative: a 2 MiB map over a transition 2 MiB leaf is DoubleMap.
// CEP:WHY: Standards 61.3 near-miss coverage; the dormant large leaf reserves its slot exactly.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_map_2m_over_transition_2m_double_map.
fn negative_map_2m_over_transition_2m_double_map() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    assert_eq!(
        subject.map_2m(VA_2M, PA_2M, PRESENT_FLAGS).unwrap_err(),
        VmmError::DoubleMap
    );
}

#[test]
// CEP:WHAT: Negative: after unmapping a dormant leaf, the locator has no stale view of it.
// CEP:WHY: Standards 61.3 near-miss coverage; the fixed locator must not over-report (the mirror of the original under-reporting defect).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm negative_query_transition_gone_after_unmap.
fn negative_query_transition_gone_after_unmap() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    let mut events = drain_buffer();
    let _ = subject.drain_tlb(&mut events).unwrap();
    let _ = subject.unmap_4k(VA_4K).unwrap();
    assert_eq!(subject.query(VA_4K), None);
    assert_eq!(subject.arena().allocated_count(), ROOT_ALLOCATED);
}
