// CEP:FILE: source/kernel/civ-vmm/tests/regression/vmm_walk_geometry_matrix.rs
// CEP:WHAT: Part one of the 50-test regression matrix for the walk_covering deepest-level classification defect found in the wave-4 restoration (the exact trigger, the 5 boundary tests, the 10 type/size tests, and the 14 context tests): the covering-leaf walk ran its not-present classification before its deepest-level leaf check, so a legal not-present 4 KiB transition leaf (a slot-occupying dormant encoding this crate mints, queries, and unmaps) was misclassified as a structurally impossible entry, making query answer None and protect refuse with InvalidEntry while not-present 2 MiB and 1 GiB leaves were located normally; this part pins the fixed classification across every leaf class, both paging modes, and the surrounding states, and part two (vmm_walk_negative_matrix.rs) carries the 20 near-miss negatives.
// CEP:WHY: Standards 61.3 (the 50-test rule) and 61.4 (the reality curve) require the fix to be proven against the whole bug class, not the single trigger: the defect class is walk-geometry drift between leaf levels (the wave-loss re-materialization also produced the walk.rs import and large.rs linkage defects the task file records), so this part exercises the mode-aware walk depths (4-level and 5-level), the three leaf granularities, the boundary children of a demoted transition leaf, and every surrounding state a transition leaf can sit in, with the mode-aware accounting anchors the file is named for.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; the scaffolding module supplies the shared constants and builders.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: dormant-slot aliasing attempts and cross-granularity probes.
// CEP:TEST-CLASS: Regression Matrix
// CEP:TEST-TARGET: civ-vmm walk_covering deepest-level leaf classification (the query and protect paths) at both paging modes
// CEP:TEST-QUOTA: 30 of the 50 tests for the walk_covering ordering defect fixed in src/walk.rs (1 exact trigger, 5 boundary, 10 type/size, 14 context here; the 20 near-miss negatives in vmm_walk_negative_matrix.rs; standards 61.3).
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios (dormant slots, refusals, full ring, exhausted arena); happy paths appear only as present-leaf control cases inside the boundary and type families.
// CEP:TEST-SCALING: every new walk-geometry failure mode adds its own matrix (standards 61.3).
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.

//! Regression matrix part one: the classification fix and its variations.

use crate::scaffold::{
    drain_buffer, space, space5, FIRST_EVENT, FRAME_BYTES, FRESH_1G_4L, FRESH_2M_4L, FRESH_4K_4L,
    LAST_CHILD, MIDDLE_CHILD, MIS_2M, MIS_4K, ONE_PENDING, PA_1G, PA_2M, PA_4K, PRESENT_FLAGS,
    REPLACEMENT, RING_SLOTS, ROOT_ALLOCATED, SPLIT_FRESH, TABLE_SLOTS, TEST_TABLES, TRANSITION,
    TRANSITION_REPLACEMENT, TWO_PENDING, VA_1G, VA_1G_NEXT, VA_2M, VA_2M_NEXT, VA_4K, VA_4K_ALT,
    VA_4K_NEXT, VA_5L_1G, VA_5L_2M, VA_5L_4K, VA_HIGH,
};
use civ_vmm::error::VmmError;
use civ_vmm::tlb::TlbEventKind;

#[test]
// CEP:WHAT: The exact trigger: a not-present 4 KiB transition leaf is located by query and protectable, the misclassification the pre-fix walk produced.
// CEP:WHY: Standards 61.3 requires the exact trigger first; the pre-fix walk answered query with None and protect with InvalidEntry for this exact state.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm regression_not_present_4k_leaf_is_located.
fn regression_not_present_4k_leaf_is_located() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION)));
    assert_eq!(
        subject.protect(VA_4K, TRANSITION_REPLACEMENT).unwrap(),
        TRANSITION
    );
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION_REPLACEMENT)));
}

#[test]
// CEP:WHAT: Boundary: the first child (slot zero) of a demoted transition leaf is located.
// CEP:WHY: Standards 61.3 boundary coverage; slot zero is the walk-geometry boundary of the child table.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm boundary_first_child_of_split_transition_leaf.
fn boundary_first_child_of_split_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    subject.split_leaf_2m(VA_2M).unwrap();
    assert_eq!(subject.query(VA_2M), Some((PA_2M, TRANSITION)));
}

#[test]
// CEP:WHAT: Boundary: the last child (slot 511) of a demoted transition leaf is located.
// CEP:WHY: Standards 61.3 boundary coverage; the last slot is the far edge of the child table.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm boundary_last_child_of_split_transition_leaf.
fn boundary_last_child_of_split_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    subject.split_leaf_2m(VA_2M).unwrap();
    let child = VA_2M + LAST_CHILD * FRAME_BYTES;
    assert_eq!(
        subject.query(child),
        Some((PA_2M + LAST_CHILD * FRAME_BYTES, TRANSITION))
    );
}

#[test]
// CEP:WHAT: Boundary: the middle child (slot 256) of a demoted transition leaf is located.
// CEP:WHY: Standards 61.3 boundary coverage; the middle slot sits between the two walk-geometry extremes.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm boundary_middle_child_of_split_transition_leaf.
fn boundary_middle_child_of_split_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    subject.split_leaf_2m(VA_2M).unwrap();
    let child = VA_2M + MIDDLE_CHILD * FRAME_BYTES;
    assert_eq!(
        subject.query(child),
        Some((PA_2M + MIDDLE_CHILD * FRAME_BYTES, TRANSITION))
    );
}

#[test]
// CEP:WHAT: Boundary: a transition leaf in the upper canonical half is located.
// CEP:WHY: Standards 61.3 boundary coverage; the upper half exercises the sign-extension geometry of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm boundary_high_half_transition_leaf.
fn boundary_high_half_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_HIGH, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_HIGH), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Boundary: the present-bit crossover in one slot; both encodings are located with only the present bit differing.
// CEP:WHY: Standards 61.3 boundary coverage; the present bit is the exact boundary between the dormant and active encodings of one leaf.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm boundary_present_bit_crossover_same_slot.
fn boundary_present_bit_crossover_same_slot() {
    let mut dormant = space(TEST_TABLES);
    dormant.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(dormant.query(VA_4K), Some((PA_4K, TRANSITION)));
    let mut active = space(TEST_TABLES);
    active.map_4k(VA_4K, PA_4K, PRESENT_FLAGS).unwrap();
    assert_eq!(active.query(VA_4K), Some((PA_4K, PRESENT_FLAGS)));
}

#[test]
// CEP:WHAT: Type/size: a transition 4 KiB leaf in a second PML4 slot (4-level mode) is located.
// CEP:WHY: Standards 61.3 type/size coverage; a different top-level slot changes every intermediate of the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_4k_four_level_second_pml4_slot.
fn size_4k_four_level_second_pml4_slot() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K_ALT, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_4K_ALT), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Type/size: a transition 2 MiB leaf (4-level mode) is located with its PS marker.
// CEP:WHY: Standards 61.3 type/size coverage; the large-page class reached the leaf check first even before the fix and must stay located.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_2m_four_level_transition_leaf.
fn size_2m_four_level_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_2M), Some((PA_2M, leaf_view)));
}

#[test]
// CEP:WHAT: Type/size: a transition 1 GiB leaf (4-level mode) is located with its PS marker.
// CEP:WHY: Standards 61.3 type/size coverage; the huge-page class is the coarsest leaf level of the geometry.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_1g_four_level_transition_leaf.
fn size_1g_four_level_transition_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_1G), Some((PA_1G, leaf_view)));
}

#[test]
// CEP:WHAT: Type/size: a transition 4 KiB leaf through the PML5 (5-level mode) is located.
// CEP:WHY: Standards 61.3 type/size coverage; the 5-level walk has one more intermediate above the same deepest-level check.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_4k_five_level_through_pml5.
fn size_4k_five_level_through_pml5() {
    let mut subject = space5(TEST_TABLES);
    subject.map_4k(VA_5L_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_5L_4K), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Type/size: a transition 2 MiB leaf (5-level mode) is located.
// CEP:WHY: Standards 61.3 type/size coverage; the PD level keeps its position when the fifth level is added.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_2m_five_level_transition_leaf.
fn size_2m_five_level_transition_leaf() {
    let mut subject = space5(TEST_TABLES);
    subject.map_2m(VA_5L_2M, PA_2M, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_5L_2M), Some((PA_2M, leaf_view)));
}

#[test]
// CEP:WHAT: Type/size: a transition 1 GiB leaf (5-level mode) is located.
// CEP:WHY: Standards 61.3 type/size coverage; the PDPT level keeps its position in the 5-level geometry.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_1g_five_level_transition_leaf.
fn size_1g_five_level_transition_leaf() {
    let mut subject = space5(TEST_TABLES);
    subject.map_1g(VA_5L_1G, PA_1G, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_5L_1G), Some((PA_1G, leaf_view)));
}

#[test]
// CEP:WHAT: Type/size: protect on a transition 4 KiB leaf returns the dormant flags, rewrites them, and queues one event.
// CEP:WHY: Standards 61.3 type/size coverage; the permission manager is the second consumer of the covering walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_protect_4k_transition.
fn size_protect_4k_transition() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.protect(VA_4K, REPLACEMENT).unwrap(), TRANSITION);
    assert_eq!(subject.query(VA_4K), Some((PA_4K, REPLACEMENT)));
    assert_eq!(subject.tlb().pending_count(), ONE_PENDING);
}

#[test]
// CEP:WHAT: Type/size: protect on a transition 2 MiB leaf preserves the physical address and the PS bit.
// CEP:WHY: Standards 61.3 type/size coverage; the large-leaf protect path shares the covering walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_protect_2m_transition_preserves_ps.
fn size_protect_2m_transition_preserves_ps() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    let old = subject.protect(VA_2M, REPLACEMENT).unwrap();
    let mut expected_old = TRANSITION;
    expected_old.large_page = true;
    let mut expected_new = REPLACEMENT;
    expected_new.large_page = true;
    assert_eq!(old, expected_old);
    assert_eq!(subject.query(VA_2M), Some((PA_2M, expected_new)));
}

#[test]
// CEP:WHAT: Type/size: unmap of a transition 4 KiB leaf returns the dormant mapping and one event.
// CEP:WHY: Standards 61.3 type/size coverage; the unmapper resolves the leaf without the covering walk and must keep agreeing with it.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_unmap_4k_transition_returns_mapping.
fn size_unmap_4k_transition_returns_mapping() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.unmap_4k(VA_4K).unwrap(), (PA_4K, TRANSITION));
    assert_eq!(subject.query(VA_4K), None);
    let mut events = drain_buffer();
    assert_eq!(subject.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);
}

#[test]
// CEP:WHAT: Type/size: every scanned child of a demoted transition leaf stays located (first, second, middle, last).
// CEP:WHY: Standards 61.3 type/size coverage; the split's 512-entry fill is the size extreme of the dormant child set.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm size_split_transition_2m_all_children_located.
fn size_split_transition_2m_all_children_located() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    subject.split_leaf_2m(VA_2M).unwrap();
    for child in [0, 1, MIDDLE_CHILD, LAST_CHILD] {
        let va = VA_2M + child * FRAME_BYTES;
        assert_eq!(
            subject.query(va),
            Some((PA_2M + child * FRAME_BYTES, TRANSITION))
        );
    }
}

#[test]
// CEP:WHAT: Context: a transition leaf beside a present leaf in the same page table; both are located.
// CEP:WHY: Standards 61.3 context coverage; neighboring occupied slots must not change the classification.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_transition_beside_present_same_pt.
fn context_transition_beside_present_same_pt() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, PRESENT_FLAGS).unwrap();
    subject.map_4k(VA_4K_NEXT, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_4K), Some((PA_4K, PRESENT_FLAGS)));
    assert_eq!(subject.query(VA_4K_NEXT), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Context: a transition 2 MiB leaf beside a present 2 MiB leaf in the same page directory.
// CEP:WHY: Standards 61.3 context coverage; sibling large leaves share the intermediate chain.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_transition_beside_present_same_pd.
fn context_transition_beside_present_same_pd() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, PRESENT_FLAGS).unwrap();
    subject.map_2m(VA_2M_NEXT, PA_2M, TRANSITION).unwrap();
    let mut present_leaf = PRESENT_FLAGS;
    present_leaf.large_page = true;
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_2M), Some((PA_2M, present_leaf)));
    assert_eq!(subject.query(VA_2M_NEXT), Some((PA_2M, leaf_view)));
}

#[test]
// CEP:WHAT: Context: an interior 4 KiB address of a transition 2 MiB leaf answers with the leaf base and PS marker.
// CEP:WHY: Standards 61.3 context coverage; the covering semantics of interior addresses must not regress.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_interior_4k_of_transition_2m_leaf.
fn context_interior_4k_of_transition_2m_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_2m(VA_2M, PA_2M, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(
        subject.query(VA_2M + MIDDLE_CHILD * FRAME_BYTES),
        Some((PA_2M, leaf_view))
    );
}

#[test]
// CEP:WHAT: Context: an interior 2 MiB address of a transition 1 GiB leaf answers with the leaf base and PS marker.
// CEP:WHY: Standards 61.3 context coverage; the huge-leaf covering semantics must not regress.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_interior_2m_of_transition_1g_leaf.
fn context_interior_2m_of_transition_1g_leaf() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(subject.query(VA_1G + MIS_2M), Some((PA_1G, leaf_view)));
}

#[test]
// CEP:WHAT: Context: mapping over a transition slot is a double map (occupancy pinned).
// CEP:WHY: Standards 61.3 context coverage; the dormant slot reserves its leaf exactly like a present one.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_map_over_transition_slot_double_map.
fn context_map_over_transition_slot_double_map() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(
        subject.map_4k(VA_4K, PA_4K, PRESENT_FLAGS).unwrap_err(),
        VmmError::DoubleMap
    );
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Context: after unmapping a transition leaf the slot is reusable by a fresh map.
// CEP:WHY: Standards 61.3 context coverage; the dormant leaf's lifecycle ends in a classified unmap, not a stuck slot.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_unmap_transition_then_remap.
fn context_unmap_transition_then_remap() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    let mut events = drain_buffer();
    let _ = subject.drain_tlb(&mut events).unwrap();
    subject.unmap_4k(VA_4K).unwrap();
    subject.map_4k(VA_4K, PA_4K, PRESENT_FLAGS).unwrap();
    assert_eq!(subject.query(VA_4K), Some((PA_4K, PRESENT_FLAGS)));
}

#[test]
// CEP:WHAT: Context: a uniform range of 512 transition pages coalesces into a not-present 2 MiB leaf that query locates.
// CEP:WHY: Standards 61.3 context coverage; the promotion can mint a dormant leaf, and the covering walk must see it.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_coalesce_uniform_transition_range.
fn context_coalesce_uniform_transition_range() {
    let mut subject = space(TEST_TABLES);
    for child in 0..TABLE_SLOTS {
        subject
            .map_4k(
                VA_2M + child * FRAME_BYTES,
                PA_2M + child * FRAME_BYTES,
                TRANSITION,
            )
            .unwrap();
    }
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(
        subject.coalesce_pages_2m(VA_2M).unwrap(),
        (PA_2M, leaf_view)
    );
    assert_eq!(subject.query(VA_2M), Some((PA_2M, leaf_view)));
}

#[test]
// CEP:WHAT: Context: a demoted transition 1 GiB leaf leaves 2 MiB dormant children that query locates.
// CEP:WHY: Standards 61.3 context coverage; the chained demotion produces dormant large children at the PD level.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_split_transition_1g_children_2m.
fn context_split_transition_1g_children_2m() {
    let mut subject = space(TEST_TABLES);
    subject.map_1g(VA_1G, PA_1G, TRANSITION).unwrap();
    subject.split_leaf_1g(VA_1G).unwrap();
    let mut leaf_view = TRANSITION;
    leaf_view.large_page = true;
    assert_eq!(
        subject.query(VA_1G + MIS_2M),
        Some((PA_1G + MIS_2M, leaf_view))
    );
}

#[test]
// CEP:WHAT: Context: protecting a transition leaf twice returns the prior flags each time and queues one event per change.
// CEP:WHY: Standards 61.3 context coverage; repeated permission changes on a dormant leaf stay classified.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_protect_transition_twice.
fn context_protect_transition_twice() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.protect(VA_4K, REPLACEMENT).unwrap(), TRANSITION);
    assert_eq!(
        subject.protect(VA_4K, TRANSITION_REPLACEMENT).unwrap(),
        REPLACEMENT
    );
    assert_eq!(subject.tlb().pending_count(), TWO_PENDING);
}

#[test]
// CEP:WHAT: Context: transition pages under two different PML5 indices are located independently and never alias.
// CEP:WHY: Standards 61.3 context coverage; the fifth level's slot isolation must hold for dormant leaves too.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_pml5_slot_isolation_transitions.
fn context_pml5_slot_isolation_transitions() {
    let mut subject = space5(TEST_TABLES);
    subject.map_4k(VA_5L_4K, PA_4K, TRANSITION).unwrap();
    subject
        .map_4k(VA_5L_1G + VA_5L_4K, PA_4K + MIS_4K, TRANSITION)
        .unwrap();
    assert_eq!(subject.query(VA_5L_4K), Some((PA_4K, TRANSITION)));
    assert_eq!(
        subject.query(VA_5L_1G + VA_5L_4K),
        Some((PA_4K + MIS_4K, TRANSITION))
    );
}

#[test]
// CEP:WHAT: Context: a full invalidation ring does not change the covering walk (query stays total and read-only).
// CEP:WHY: Standards 61.3 context coverage; the read-only locator must not interact with the ring state.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_query_total_with_full_ring.
fn context_query_total_with_full_ring() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    for step in 0..RING_SLOTS {
        subject
            .map_4k(VA_2M + step as u64 * FRAME_BYTES, PA_2M, PRESENT_FLAGS)
            .unwrap();
    }
    for step in 0..RING_SLOTS {
        subject.unmap_4k(VA_2M + step as u64 * FRAME_BYTES).unwrap();
    }
    assert_eq!(subject.tlb().pending_count(), RING_SLOTS);
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Context: an exhausted arena does not change the covering walk for an existing dormant leaf.
// CEP:WHY: Standards 61.3 context coverage; the read-only locator never allocates.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_query_total_with_exhausted_arena.
fn context_query_total_with_exhausted_arena() {
    let mut subject = space((ROOT_ALLOCATED + FRESH_4K_4L) as usize);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.arena().free_popcount(), 0);
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION)));
}

#[test]
// CEP:WHAT: Context: an absent neighbor region answers None while the dormant leaf stays located.
// CEP:WHY: Standards 61.3 context coverage; the locator reports only occupied slots, dormant or present.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_query_absent_neighbor_region_none.
fn context_query_absent_neighbor_region_none() {
    let mut subject = space(TEST_TABLES);
    subject.map_4k(VA_4K, PA_4K, TRANSITION).unwrap();
    assert_eq!(subject.query(VA_4K), Some((PA_4K, TRANSITION)));
    assert_eq!(subject.query(VA_4K_ALT), None);
}

#[test]
// CEP:WHAT: Context: the mode-aware walk-depth accounting anchors (fresh tables per granularity and mode) that the matrix is named for.
// CEP:WHY: Standards 61.3 context coverage; the fresh-table counts are the public observable of the mode-aware target depth at each granularity.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_walk_geometry_accounting_anchors.
fn context_walk_geometry_accounting_anchors() {
    let mut four = space(TEST_TABLES);
    four.map_2m(VA_2M, PA_2M, PRESENT_FLAGS).unwrap();
    assert_eq!(four.arena().allocated_count(), ROOT_ALLOCATED + FRESH_2M_4L);
    four.map_1g(VA_1G_NEXT, PA_1G, PRESENT_FLAGS).unwrap();
    assert_eq!(
        four.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_2M_4L + FRESH_1G_4L
    );
}

#[test]
// CEP:WHAT: Context: the five-level walk-depth accounting anchor (one extra intermediate per coarse map) and the interior query of a five-level 2 MiB leaf.
// CEP:WHY: Standards 61.3 context coverage; the five-level anchor pins the mode-aware target depth the split and coalesce engines share.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline.
// CEP:EVIDENCE: cargo test -p civ-vmm context_walk_geometry_accounting_anchors_five_level.
fn context_walk_geometry_accounting_anchors_five_level() {
    let mut five = space5(TEST_TABLES);
    five.map_2m(VA_5L_2M, PA_2M, PRESENT_FLAGS).unwrap();
    assert_eq!(
        five.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_2M_4L + SPLIT_FRESH
    );
    let mut leaf_view = PRESENT_FLAGS;
    leaf_view.large_page = true;
    assert_eq!(
        five.query(VA_5L_2M + MIS_2M - MIS_4K),
        Some((PA_2M, leaf_view))
    );
}
