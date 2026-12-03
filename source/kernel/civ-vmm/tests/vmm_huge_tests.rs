// CEP:FILE: source/kernel/civ-vmm/tests/vmm_huge_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the huge-page split and coalesce surface (ticket CEP-100): the 2 MiB demotion matrix (neutrality against the 4 KiB stride oracle at the first, middle, and last children; the 1 GiB demotion matrix against the 2 MiB stride oracle plus the chained demotion; the argument and granularity and absence refusals; the arena-exhaustion and ring-full aborts with byte-identical state; the not-present transition leaf) and the promotion matrix (the exactly uniform contiguous aligned 512-mapping precondition at both granularities; the NotCoalescible family of an unoccupied slot at either end, differing permissions, a non-contiguous physical run, and a misaligned run base; the GranularityMismatch family of an already-coalesced leaf and finer mappings under a 1 GiB promotion; the ring-full abort; and the split-then-coalesce round trip at both granularities).
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; design.md 4.5 obligations (no unauthorized mapping, no stale mapping after required invalidation, no use-after-free) make demotion neutrality, the promotion precondition, the exactly-one-event discipline, and the byte-identical refusal paths the properties that must be pinned before huge-page management can be trusted, and ticket CEP-100 names exactly this scope.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: non-uniform and non-contiguous ranges, misaligned bases, partial occupancy, a full invalidation ring, and arena exhaustion.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm AddressSpace huge-page operations (split_leaf_2m, split_leaf_1g, coalesce_pages_2m, coalesce_pages_1g)
// CEP:TEST-QUOTA: 2 named scenario families in this file (split matrix MEM-c16, coalesce matrix MEM-c17); Kani harnesses per src/proofs_huge.rs (6 harnesses); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios (refusals, aborts, non-uniform ranges); happy paths appear only as round-trip baselines inside the adversarial families
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log

//! Adversarial tests for the huge-page split and coalesce surface.

use civ_vmm::addr::PD_SHIFT;
use civ_vmm::arena::PageTableArena;
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use civ_vmm::error::VmmError;
use civ_vmm::flags::MapFlags;
use civ_vmm::space::AddressSpace;
use civ_vmm::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Tables in the standard test arena: the root plus enough for a split or
/// coalesce scenario and its ring-fill region.
const TEST_TABLES: usize = 8;
/// Tables for the split exhaustion scenario: the root plus the two tables
/// a 2 MiB map allocates, so the split cannot allocate its child.
const EXHAUST_SPLIT_TABLES: usize = 3;
/// Fresh tables one 2 MiB map allocates.
const FRESH_2M_TABLES: u64 = 2;
/// Fresh tables one 1 GiB map allocates in 4-level mode.
const FRESH_1G_TABLES: u64 = 1;
/// One additional fresh table a split allocates.
const SPLIT_FRESH_TABLES: u64 = 1;
/// Fresh tables 512 4 KiB mappings in one page table allocate.
const FRESH_FULL_PT_TABLES: u64 = 3;
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;
/// Read-write-present leaf flags used as the baseline mapping.
const RW_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Read-write-present flags with the accessed marker.
const AD_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: true,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Not-present-but-writable: the legal transition encoding.
const TRANSITION_FLAGS: MapFlags = MapFlags {
    present: false,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// A canonical 2 MiB-aligned page in the low half.
const VA_2M: u64 = 0x0000_0000_0040_0000;
/// An independent 2 MiB region for refusals and ring fill.
const VA_2M_ALT: u64 = 0x0000_0000_0080_0000;
/// A third 2 MiB region for the transition leaf.
const VA_2M_TRANS: u64 = 0x0000_0000_00C0_0000;
/// A canonical 1 GiB-aligned page in the low half, in its own PML4 slot.
const VA_1G: u64 = 0x0000_0080_0000_0000;
/// A 4 KiB-misaligned variant of VA_2M.
const VA_2M_MIS_4K: u64 = VA_2M + TABLE_FRAME_BYTES;
/// A 2 MiB-misaligned variant of VA_1G.
const VA_1G_MIS_2M: u64 = VA_1G + (1u64 << PD_SHIFT);
/// Just above the low canonical half: bit 47 set, upper bits clear.
const VA_NON_CANONICAL: u64 = 0x0000_8000_0000_0000;
/// A 4 KiB-aligned physical page above the pool.
const PA_4K: u64 = 0x0000_0000_0010_0000;
/// A 2 MiB-aligned physical page above the pool.
const PA_2M: u64 = 0x0000_0000_0040_0000;
/// A second 2 MiB-aligned physical page.
const PA_2M_ALT: u64 = 0x0000_0000_0080_0000;
/// A 1 GiB-aligned physical page above the pool.
const PA_1G: u64 = 0x0000_0004_0000_0000;
/// Offset of the middle child of a split.
const MIDDLE_CHILD: u64 = 256;
/// Offset of the last child of a split.
const LAST_CHILD: u64 = 511;
/// One pending event.
const ONE_PENDING: usize = 1;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;

/// Builds an address space over a leaked backing of the given table count.
// CEP:WHAT: Builds a fresh address space over leaked test memory.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
fn build_space(tables: usize) -> AddressSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    AddressSpace::new(PageTableArena::new(backing).expect("test arena must be valid"))
}

/// Copies the whole backing for byte-equality transactionality asserts.
// CEP:WHAT: Backing snapshot helper.
// CEP:WHY: Transactionality properties compare every table word across a refused operation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(words) per snapshot.
// CEP:EVIDENCE: cargo test -p civ-vmm split and coalesce matrices (MEM-c16, MEM-c17).
fn snapshot(space: &AddressSpace<'_>) -> Vec<u64> {
    space.arena().backing().to_vec()
}

/// Builds a reusable drain buffer of the ring capacity.
// CEP:WHAT: Drain buffer helper.
// CEP:WHY: Every drain scenario needs a capacity-sized event buffer without repeating the initializer.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: The buffer only holds drained events.
// CEP:COST: O(RING_CAPACITY) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm split and coalesce matrices (MEM-c16, MEM-c17).
fn drain_buffer() -> [TlbEvent; RING_CAPACITY] {
    [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY]
}

#[test]
// CEP:ID: MEM-c16
// CEP:WHAT: Exercises the huge-page demotion matrix: 2 MiB and 1 GiB neutrality against the stride oracle at the first, middle, and last children (with the 4 KiB and 2 MiB views respectively), the chained 1 GiB-then-2 MiB demotion, the argument and granularity and absence refusals, the arena-exhaustion and ring-full aborts with byte-identical state and no event, the not-present transition leaf, and the accounting and event discipline of every success.
// CEP:WHY: ticket CEP-100 and design.md 4.5 no unauthorized mapping and no stale mapping after required invalidation: the demotion must reproduce the covering translation exactly (no permission widening, no frame drift), must queue exactly one event before its mutation, and must leave byte-identical state on every refusal, or the split would be a privilege boundary instead of a structure change (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 8-table arena plus a dedicated 3-table exhaustion arena.
// CEP:COST: O(words) snapshot comparisons per refusal.
// CEP:EVIDENCE: cargo test -p civ-vmm test_split_matrix; results recorded in verification/evidence/test-run.log.
fn test_split_matrix() {
    let mut space = build_space(TEST_TABLES);
    let baseline = space.arena().allocated_count();
    let mut events = drain_buffer();

    // Argument refusals before any leaf exists.
    assert_eq!(
        space.split_leaf_2m(VA_2M_MIS_4K).unwrap_err(),
        VmmError::Unaligned,
        "a 2 MiB split needs a 2 MiB-aligned address"
    );
    assert_eq!(
        space.split_leaf_2m(VA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        space.split_leaf_2m(VA_2M).unwrap_err(),
        VmmError::NotMapped,
        "splitting an unmapped region is classified"
    );
    assert_eq!(
        space.split_leaf_1g(VA_1G_MIS_2M).unwrap_err(),
        VmmError::Unaligned,
        "a 1 GiB split needs a 1 GiB-aligned address"
    );
    assert_eq!(space.split_leaf_1g(VA_1G).unwrap_err(), VmmError::NotMapped);

    // Splitting a region that holds finer mappings is a granularity
    // mismatch, not a cascade.
    space
        .map_4k(VA_2M_ALT, PA_4K, RW_FLAGS)
        .expect("4 KiB mapping in the alternate region");
    assert_eq!(
        space.split_leaf_2m(VA_2M_ALT).unwrap_err(),
        VmmError::GranularityMismatch,
        "there is no leaf to demote over 4 KiB mappings"
    );
    space.unmap_4k(VA_2M_ALT).expect("release the 4 KiB page");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);

    // 2 MiB demotion: neutrality against the stride oracle at the first,
    // middle, and last children, one fresh table, and one Split event.
    space
        .map_2m(VA_2M, PA_2M, RW_FLAGS)
        .expect("2 MiB map before the split");
    assert_eq!(space.arena().allocated_count(), baseline + FRESH_2M_TABLES);
    let before = snapshot(&space);
    space
        .split_leaf_2m(VA_2M)
        .expect("2 MiB split must succeed");
    let _ = before;
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES + SPLIT_FRESH_TABLES
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_2M);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);
    let mut page_flags = RW_FLAGS;
    page_flags.large_page = false;
    for child in [0, 1, MIDDLE_CHILD, LAST_CHILD] {
        let offset = child * TABLE_FRAME_BYTES;
        assert_eq!(
            space.query(VA_2M + offset),
            Some((PA_2M + offset, page_flags)),
            "the split must preserve the cumulative translation"
        );
    }

    // The second split of the now-fine region is a granularity mismatch.
    assert_eq!(
        space.split_leaf_2m(VA_2M).unwrap_err(),
        VmmError::GranularityMismatch,
        "the range is already at 4 KiB granularity"
    );
    assert_eq!(
        space.tlb().pending_count(),
        0,
        "a refused split queues nothing"
    );

    // A 4 KiB unmap under the split range works and keeps the table until
    // the last child goes away.
    let unmapped = space.unmap_4k(VA_2M).expect("unmap the first child");
    assert_eq!(unmapped, (PA_2M, page_flags));
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES + SPLIT_FRESH_TABLES,
        "511 remaining children keep every table"
    );

    // 1 GiB demotion: neutrality against the 2 MiB stride oracle, one
    // fresh table, one Split event, and the chained 2 MiB demotion.
    space
        .map_1g(VA_1G, PA_1G, RW_FLAGS)
        .expect("1 GiB map before the split");
    space
        .split_leaf_1g(VA_1G)
        .expect("1 GiB split must succeed");
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES + SPLIT_FRESH_TABLES + FRESH_1G_TABLES + SPLIT_FRESH_TABLES
    );
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_1G);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);
    let mut leaf_2m_flags = RW_FLAGS;
    leaf_2m_flags.large_page = true;
    for child in [0, 1, MIDDLE_CHILD, LAST_CHILD] {
        let offset = child * (1u64 << PD_SHIFT);
        assert_eq!(
            space.query(VA_1G + offset),
            Some((PA_1G + offset, leaf_2m_flags)),
            "the 1 GiB split must preserve the cumulative translation"
        );
    }
    assert_eq!(
        space.unmap_1g(VA_1G).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 1 GiB unmap over the demoted range is refused, not cascaded"
    );
    space
        .split_leaf_2m(VA_1G + (1u64 << PD_SHIFT))
        .expect("the chained 2 MiB demotion");
    assert_eq!(
        space.query(VA_1G + (1u64 << PD_SHIFT) + TABLE_FRAME_BYTES),
        Some((PA_1G + (1u64 << PD_SHIFT) + TABLE_FRAME_BYTES, page_flags)),
        "the chained demotion reaches 4 KiB granularity"
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_1G + (1u64 << PD_SHIFT));
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);
    assert_eq!(
        space.map_1g(VA_1G, PA_1G, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "the occupied demoted range blocks the 1 GiB remap"
    );
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        TEST_TABLES as u64,
        "accounting must never drift"
    );

    // The not-present transition leaf splits exactly like a present one.
    let mut transition_leaf = TRANSITION_FLAGS;
    transition_leaf.large_page = true;
    let mut transition_page = TRANSITION_FLAGS;
    transition_page.large_page = false;
    space
        .map_2m(VA_2M_TRANS, PA_2M_ALT, TRANSITION_FLAGS)
        .expect("a not-present 2 MiB leaf is a legal transition encoding");
    assert_eq!(
        space.query(VA_2M_TRANS),
        Some((PA_2M_ALT, transition_leaf)),
        "the not-present leaf answers queries with the PS marker set"
    );
    space
        .split_leaf_2m(VA_2M_TRANS)
        .expect("a transition leaf splits exactly like a present one");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(space.query(VA_2M_TRANS), Some((PA_2M_ALT, transition_page)));
    assert_eq!(
        space
            .unmap_4k(VA_2M_TRANS + MIDDLE_CHILD * TABLE_FRAME_BYTES)
            .expect("a transition child unmaps exactly like a present one"),
        (
            PA_2M_ALT + MIDDLE_CHILD * TABLE_FRAME_BYTES,
            transition_page
        )
    );
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);

    // Arena exhaustion: the split aborts with byte-identical state.
    let mut tiny = build_space(EXHAUST_SPLIT_TABLES);
    tiny.map_2m(VA_2M, PA_2M, RW_FLAGS)
        .expect("the 2 MiB map consumes every free table");
    let before = snapshot(&tiny);
    assert_eq!(
        tiny.split_leaf_2m(VA_2M).unwrap_err(),
        VmmError::ArenaExhausted,
        "a split with no free table aborts"
    );
    assert_eq!(
        snapshot(&tiny),
        before,
        "the exhausted split mutates nothing"
    );
    assert_eq!(
        tiny.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_2M_TABLES
    );
    let mut leaf_flags = RW_FLAGS;
    leaf_flags.large_page = true;
    assert_eq!(tiny.query(VA_2M), Some((PA_2M, leaf_flags)));

    // Ring-full abort: sixteen 4 KiB unmaps fill the ring in a second
    // region, the split is refused with byte-identical state and no
    // event, and it succeeds after a drain.
    let mut full = build_space(TEST_TABLES);
    full.map_2m(VA_2M, PA_2M, RW_FLAGS)
        .expect("the leaf to split");
    for step in 0..RING_CAPACITY {
        full.map_4k(
            VA_2M_ALT + (step as u64) * TABLE_FRAME_BYTES,
            PA_4K + (step as u64) * TABLE_FRAME_BYTES,
            RW_FLAGS,
        )
        .expect("ring fill map");
    }
    for step in 0..RING_CAPACITY {
        full.unmap_4k(VA_2M_ALT + (step as u64) * TABLE_FRAME_BYTES)
            .expect("ring fill unmap");
    }
    assert_eq!(full.tlb().pending_count(), RING_CAPACITY);
    let before = snapshot(&full);
    assert_eq!(
        full.split_leaf_2m(VA_2M).unwrap_err(),
        VmmError::TlbFull,
        "a full ring must abort the split before any mutation"
    );
    assert_eq!(snapshot(&full), before, "the TlbFull abort mutates nothing");
    assert_eq!(full.query(VA_2M), Some((PA_2M, leaf_flags)));
    assert_eq!(
        full.tlb().pending_count(),
        RING_CAPACITY,
        "the aborted split enqueues nothing"
    );
    assert_eq!(full.drain_tlb(&mut events).unwrap(), RING_CAPACITY);
    full.split_leaf_2m(VA_2M)
        .expect("the split after a drain succeeds");
    assert_eq!(full.tlb().pending_count(), ONE_PENDING);
    assert_eq!(
        full.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_2M_TABLES + SPLIT_FRESH_TABLES
    );
}

#[test]
// CEP:ID: MEM-c17
// CEP:WHAT: Exercises the huge-page promotion matrix: the exactly uniform 512-mapping precondition at 2 MiB (round trip from the split, accounting, one Coalesce event) and at 1 GiB (round trip from the 1 GiB split), the NotCoalescible family (an unoccupied slot at either end, differing permissions, a non-contiguous physical run, a misaligned run base, and finer mappings under a 1 GiB promotion), the GranularityMismatch family (an already-coalesced leaf), the argument and absence refusals, and the ring-full abort with byte-identical state.
// CEP:WHY: ticket CEP-100 and design.md 4.5 no unauthorized mapping and no use-after-free: the promotion precondition is exactly the neutrality condition, so every violation must be a typed refusal with no partial coalesce and no queued event, and the folded table must be scrubbed so no stale child entry survives (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 8-table arena.
// CEP:COST: O(words) snapshot comparisons per refusal; O(512) mappings per uniform-range setup.
// CEP:EVIDENCE: cargo test -p civ-vmm test_coalesce_matrix; results recorded in verification/evidence/test-run.log.
fn test_coalesce_matrix() {
    let mut events = drain_buffer();
    let mut leaf_flags = RW_FLAGS;
    leaf_flags.large_page = true;
    let mut page_flags = RW_FLAGS;
    page_flags.large_page = false;

    // Argument and absence refusals.
    let mut space = build_space(TEST_TABLES);
    let baseline = space.arena().allocated_count();
    assert_eq!(
        space.coalesce_pages_2m(VA_2M_MIS_4K).unwrap_err(),
        VmmError::Unaligned,
        "a 2 MiB coalesce needs a 2 MiB-aligned address"
    );
    assert_eq!(
        space.coalesce_pages_2m(VA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        space.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotMapped,
        "coalescing an unmapped region is classified"
    );
    assert_eq!(
        space.coalesce_pages_1g(VA_1G_MIS_2M).unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        space.coalesce_pages_1g(VA_1G).unwrap_err(),
        VmmError::NotMapped
    );

    // An already-coalesced leaf is a granularity mismatch, never a fold.
    space
        .map_2m(VA_2M, PA_2M, RW_FLAGS)
        .expect("the leaf to refuse");
    let before = snapshot(&space);
    assert_eq!(
        space.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::GranularityMismatch,
        "the range is one mapping, not 512"
    );
    assert_eq!(snapshot(&space), before);
    assert_eq!(space.tlb().pending_count(), 0);

    // 2 MiB round trip: 512 uniform contiguous mappings fold back into
    // the exact leaf the split demoted, the folded table is released, and
    // exactly one Coalesce event is queued.
    space.split_leaf_2m(VA_2M).expect("demote the leaf");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let coalesced = space
        .coalesce_pages_2m(VA_2M)
        .expect("the uniform range must fold");
    assert_eq!(coalesced, (PA_2M, leaf_flags));
    assert_eq!(space.query(VA_2M), Some((PA_2M, leaf_flags)));
    assert_eq!(
        space.query(VA_2M + LAST_CHILD * TABLE_FRAME_BYTES),
        Some((PA_2M, leaf_flags)),
        "an interior page of the folded leaf answers with the leaf base"
    );
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES,
        "the folded table returns to the free list"
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_2M);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Coalesce);

    // The NotCoalescible family over a fresh split range.
    space
        .split_leaf_2m(VA_2M)
        .expect("demote again for the refusal family");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let target = VA_2M + MIDDLE_CHILD * TABLE_FRAME_BYTES;
    let _ = space
        .protect(target, AD_FLAGS)
        .expect("differing permissions");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let before_protect = snapshot(&space);
    assert_eq!(
        space.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible,
        "differing permissions refuse the fold"
    );
    assert_eq!(
        snapshot(&space),
        before_protect,
        "the permission refusal leaves the non-uniform range intact"
    );
    let unmapped = space.unmap_4k(target).expect("unoccupied slot setup");
    assert_eq!(
        unmapped,
        (PA_2M + MIDDLE_CHILD * TABLE_FRAME_BYTES, AD_FLAGS)
    );
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let before_unmap = snapshot(&space);
    assert_eq!(
        space.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible,
        "an unoccupied middle slot refuses the fold"
    );
    assert_eq!(
        snapshot(&space),
        before_unmap,
        "no refusal partially coalesces"
    );
    assert_eq!(space.tlb().pending_count(), 0);
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES + SPLIT_FRESH_TABLES
    );

    // An unoccupied first slot is the same refusal on the other branch.
    let mut first = build_space(TEST_TABLES);
    for child in 1..ENTRIES_PER_TABLE as u64 {
        first
            .map_4k(
                VA_2M + child * TABLE_FRAME_BYTES,
                PA_2M + child * TABLE_FRAME_BYTES,
                RW_FLAGS,
            )
            .expect("uniform page");
    }
    assert_eq!(
        first.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible,
        "an unoccupied first slot refuses the fold"
    );

    // A non-contiguous physical run and a misaligned run base refuse the
    // fold; a contiguous aligned run over a 2 MiB-misaligned base is the
    // misaligned family.
    let mut run = build_space(TEST_TABLES);
    for child in 0..ENTRIES_PER_TABLE as u64 {
        let pa = if child == MIDDLE_CHILD {
            PA_2M + MIDDLE_CHILD * TABLE_FRAME_BYTES + 2 * TABLE_FRAME_BYTES
        } else {
            PA_2M + child * TABLE_FRAME_BYTES
        };
        run.map_4k(VA_2M + child * TABLE_FRAME_BYTES, pa, RW_FLAGS)
            .expect("page of the non-contiguous run");
    }
    assert_eq!(
        run.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible,
        "a non-contiguous physical run refuses the fold"
    );
    let mut skewed = build_space(TEST_TABLES);
    for child in 0..ENTRIES_PER_TABLE as u64 {
        skewed
            .map_4k(
                VA_2M + child * TABLE_FRAME_BYTES,
                PA_2M + TABLE_FRAME_BYTES + child * TABLE_FRAME_BYTES,
                RW_FLAGS,
            )
            .expect("page of the misaligned run");
    }
    assert_eq!(
        skewed.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::NotCoalescible,
        "a run base that is not 2 MiB-aligned refuses the fold"
    );

    // The 2 MiB happy-path fold over directly mapped pages (not from a
    // split): 512 uniform contiguous pages become one leaf.
    let mut direct = build_space(TEST_TABLES);
    for child in 0..ENTRIES_PER_TABLE as u64 {
        direct
            .map_4k(
                VA_2M + child * TABLE_FRAME_BYTES,
                PA_2M + child * TABLE_FRAME_BYTES,
                RW_FLAGS,
            )
            .expect("uniform page");
    }
    assert_eq!(
        direct.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_FULL_PT_TABLES
    );
    assert_eq!(
        direct.coalesce_pages_2m(VA_2M).expect("the direct fold"),
        (PA_2M, leaf_flags)
    );
    assert_eq!(direct.query(VA_2M), Some((PA_2M, leaf_flags)));
    assert_eq!(
        direct.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_2M_TABLES
    );
    assert_eq!(direct.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Coalesce);

    // 1 GiB round trip: the demoted range folds back into the exact leaf,
    // and finer 4 KiB mappings under a 1 GiB promotion are NotCoalescible.
    let mut huge = build_space(TEST_TABLES);
    huge.map_1g(VA_1G, PA_1G, RW_FLAGS)
        .expect("the 1 GiB leaf to round trip");
    let original = huge.query(VA_1G);
    huge.split_leaf_1g(VA_1G).expect("demote the 1 GiB leaf");
    assert_eq!(huge.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let coalesced = huge
        .coalesce_pages_1g(VA_1G)
        .expect("the uniform 2 MiB range must fold");
    assert_eq!(coalesced, (PA_1G, leaf_flags));
    assert_eq!(huge.query(VA_1G), original);
    assert_eq!(
        huge.arena().allocated_count(),
        ROOT_ALLOCATED + FRESH_1G_TABLES
    );
    assert_eq!(huge.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_1G);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Coalesce);
    huge.split_leaf_1g(VA_1G)
        .expect("demote again for the refusal");
    assert_eq!(huge.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let _ = huge
        .protect(VA_1G + 3 * (1u64 << PD_SHIFT), AD_FLAGS)
        .expect("make one middle 2 MiB leaf non-uniform");
    assert_eq!(huge.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    let before = snapshot(&huge);
    assert_eq!(
        huge.coalesce_pages_1g(VA_1G).unwrap_err(),
        VmmError::NotCoalescible,
        "a non-uniform middle leaf refuses the 1 GiB fold"
    );
    assert_eq!(snapshot(&huge), before);
    let mut finer = build_space(TEST_TABLES);
    finer
        .map_4k(VA_1G, PA_4K, RW_FLAGS)
        .expect("4 KiB mapping under the 1 GiB range");
    assert_eq!(
        finer.coalesce_pages_1g(VA_1G).unwrap_err(),
        VmmError::NotCoalescible,
        "finer mappings under a 1 GiB promotion refuse the fold"
    );

    // Ring-full abort: the uniform range is intact and the fold is
    // refused with byte-identical state until a drain frees the ring.
    let mut blocked = build_space(TEST_TABLES);
    blocked
        .map_2m(VA_2M_ALT, PA_2M_ALT, RW_FLAGS)
        .expect("the ring-fill leaf is a different region");
    blocked
        .split_leaf_2m(VA_2M_ALT)
        .expect("demote the fill leaf");
    assert_eq!(blocked.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    for step in 0..ENTRIES_PER_TABLE as u64 {
        blocked
            .map_4k(
                VA_2M + step * TABLE_FRAME_BYTES,
                PA_2M + step * TABLE_FRAME_BYTES,
                RW_FLAGS,
            )
            .expect("uniform page of the blocked fold");
    }
    for step in 0..RING_CAPACITY {
        blocked
            .unmap_4k(VA_2M_ALT + (step as u64) * TABLE_FRAME_BYTES)
            .expect("ring fill unmap");
    }
    assert_eq!(blocked.tlb().pending_count(), RING_CAPACITY);
    let before = snapshot(&blocked);
    assert_eq!(
        blocked.coalesce_pages_2m(VA_2M).unwrap_err(),
        VmmError::TlbFull,
        "a full ring must abort the fold before any mutation"
    );
    assert_eq!(
        snapshot(&blocked),
        before,
        "the TlbFull abort mutates nothing"
    );
    assert_eq!(
        blocked.query(VA_2M),
        Some((PA_2M, page_flags)),
        "the refused fold leaves the 512 mappings intact"
    );
    assert_eq!(blocked.drain_tlb(&mut events).unwrap(), RING_CAPACITY);
    assert_eq!(
        blocked
            .coalesce_pages_2m(VA_2M)
            .expect("the fold after a drain"),
        (PA_2M, leaf_flags)
    );
    assert_eq!(blocked.tlb().pending_count(), ONE_PENDING);
}
