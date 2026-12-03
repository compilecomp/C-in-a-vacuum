// CEP:FILE: source/kernel/civ-vmm/tests/vmm_1g_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the 1 GiB leaf surface (ticket CEP-102): the leaf mapping matrix (accounting, covering and interior queries, empty-slot placement in an existing PDPT), the full argument refusal matrix (misalignment at 4 KiB and 2 MiB offsets, non-canonical addresses, misaligned and unencodable and pool-aliased physical addresses, refused flag arguments including the structural large-page flag), the double-map refusal with byte-equality, the cross-granularity overlap matrix in both directions against 4 KiB and 2 MiB mappings (map and unmap and protect on each side), permission replacement over a whole 1 GiB leaf preserving the physical address and the PS bit, and the ring-full abort of the 1 GiB unmap with byte-identical state until a drain frees the ring.
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; design.md 4.5 obligations (no unauthorized mapping, no stale mapping after required invalidation) make the third leaf class's overlap rules, its alignment class, and its fail-closed invalidation ordering the properties that must be pinned before the 1 GiB surface can be trusted, and ticket CEP-102 names exactly this scope.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: misaligned and non-canonical addresses, pool-aliased physical addresses, cross-granularity aliasing attempts, and a full invalidation ring.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm AddressSpace 1 GiB operations (map_1g, unmap_1g) and the shared walk engine's 1 GiB paths
// CEP:TEST-QUOTA: 1 named scenario family in this file (1 GiB leaf matrix MEM-c15); the split and coalesce families live in tests/vmm_huge_tests.rs; Kani harnesses per src/proofs_huge.rs; targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios (refusals, overlaps, ring-full); happy paths appear only as round-trip baselines inside the adversarial family
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log

//! Adversarial tests for the 1 GiB huge-page surface.

use civ_vmm::addr::{PDPT_SHIFT, PD_SHIFT, PT_SHIFT};
use civ_vmm::arena::PageTableArena;
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use civ_vmm::error::VmmError;
use civ_vmm::flags::MapFlags;
use civ_vmm::space::AddressSpace;
use civ_vmm::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Tables in the standard test arena: the root plus enough for the 1 GiB
/// leaf, the neighboring finer mappings, and the ring-fill pages.
const TEST_TABLES: usize = 12;
/// Fresh tables one 1 GiB map allocates in 4-level mode (the PDPT; the
/// leaf sits directly in it).
const FRESH_1G_TABLES: u64 = 1;
/// Fresh tables the neighboring 4 KiB mapping allocates beside the PDPT
/// (a page directory and a page table; the PDPT is shared).
const FRESH_NEIGHBOR_4K_TABLES: u64 = 2;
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
/// Read-only user no-execute flags used as the protect replacement.
const USER_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: false,
    user: true,
    accessed: false,
    dirty: false,
    no_execute: true,
    large_page: false,
};
/// Dirty without accessed: the refused combination.
const DIRTY_NO_ACCESS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: false,
    dirty: true,
    no_execute: false,
    large_page: false,
};
/// A canonical 1 GiB-aligned page in the low half.
const VA_1G: u64 = 0x0000_0004_0000_0000;
/// The next 1 GiB region (the same PDPT table, a different slot).
const VA_1G_NEXT: u64 = VA_1G + (1u64 << PDPT_SHIFT);
/// A third 1 GiB region (the empty-slot placement witness).
const VA_1G_THIRD: u64 = VA_1G + 2 * (1u64 << PDPT_SHIFT);
/// A 4 KiB-misaligned variant of VA_1G.
const VA_1G_MIS_4K: u64 = VA_1G + (1u64 << PT_SHIFT);
/// A 2 MiB-misaligned variant of VA_1G.
const VA_1G_MIS_2M: u64 = VA_1G + (1u64 << PD_SHIFT);
/// An interior 4 KiB page of the 1 GiB region.
const VA_1G_IN_4K: u64 = VA_1G + (1u64 << PT_SHIFT);
/// An interior 2 MiB page of the 1 GiB region.
const VA_1G_IN_2M: u64 = VA_1G + (1u64 << PD_SHIFT);
/// Just above the low canonical half: bit 47 set, upper bits clear.
const VA_NON_CANONICAL: u64 = 0x0000_8000_0000_0000;
/// A 1 GiB-aligned physical page above the pool of the standard arena.
const PA_1G: u64 = 0x0000_0004_0000_0000;
/// A second 1 GiB-aligned physical page.
const PA_1G_ALT: u64 = PA_1G + (1u64 << PDPT_SHIFT);
/// A 4 KiB-aligned physical page above the pool.
const PA_4K: u64 = 0x0000_0000_0010_0000;
/// A 2 MiB-aligned physical page above the pool.
const PA_2M: u64 = 0x0000_0000_0040_0000;
/// A physical address with bits above the encodable window.
const PA_OVERFLOW: u64 = u64::MAX;
/// The zero physical address: 1 GiB-aligned and inside every pool.
const PA_ZERO: u64 = 0;
/// One pending event.
const ONE_PENDING: usize = 1;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// Pages mapped for the ring-full family: the ring capacity plus the one
/// whose unmap must be refused while the ring is full.
const RING_PAGES: usize = RING_CAPACITY + 1;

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
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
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
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
fn drain_buffer() -> [TlbEvent; RING_CAPACITY] {
    [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY]
}

#[test]
// CEP:ID: MEM-c15
// CEP:WHAT: Exercises the 1 GiB leaf matrix: mapping with accounting and covering plus interior queries, the empty-slot placement in an existing PDPT, the full argument refusal family, the double-map refusal with byte equality, the cross-granularity overlap family in both directions (map, unmap, and protect on the 4 KiB, 2 MiB, and 1 GiB sides), permission replacement preserving the physical address and the PS bit, the exact unmap with empty-intermediate release and the HugePage event, and the ring-full abort with byte-identical state until a drain frees the ring.
// CEP:WHY: ticket CEP-102 and design.md 4.5 no unauthorized mapping and no stale mapping after required invalidation: the third leaf class must refuse every aliasing attempt in both directions, must replace only permissions, and must abort its unmap fail-closed when the invalidation ring is full, or the 1 GiB surface would silently drop or stale-map entire gibibyte ranges (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 12-table arena.
// CEP:COST: O(words) snapshot comparisons per refusal.
// CEP:EVIDENCE: cargo test -p civ-vmm test_1g_leaf_matrix; results recorded in verification/evidence/test-run.log.
fn test_1g_leaf_matrix() {
    let mut space = build_space(TEST_TABLES);
    let baseline = space.arena().allocated_count();
    let mut leaf_flags = RW_FLAGS;
    leaf_flags.large_page = true;
    let mut protected_flags = USER_FLAGS;
    protected_flags.large_page = true;
    let mut events = drain_buffer();

    // Argument refusals: every classification happens before allocation.
    assert_eq!(
        space.map_1g(VA_1G_MIS_4K, PA_1G, RW_FLAGS).unwrap_err(),
        VmmError::Unaligned,
        "a 4 KiB-misaligned 1 GiB map is refused"
    );
    assert_eq!(
        space.map_1g(VA_1G_MIS_2M, PA_1G, RW_FLAGS).unwrap_err(),
        VmmError::Unaligned,
        "a 2 MiB-misaligned 1 GiB map is refused"
    );
    assert_eq!(
        space.map_1g(VA_NON_CANONICAL, PA_1G, RW_FLAGS).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        space.map_1g(VA_1G, VA_1G_MIS_4K, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a 4 KiB-misaligned physical base is refused, not truncated"
    );
    assert_eq!(
        space.map_1g(VA_1G, VA_1G_MIS_2M, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a 2 MiB-misaligned physical base is refused, not truncated"
    );
    assert_eq!(
        space.map_1g(VA_1G, PA_OVERFLOW, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a beyond-52-bit physical base is refused"
    );
    assert_eq!(
        space.map_1g(VA_1G, PA_ZERO, RW_FLAGS).unwrap_err(),
        VmmError::PaInPool,
        "the zero frame is the pool floor and cannot be a data page"
    );
    assert_eq!(
        space.map_1g(VA_1G, PA_1G, DIRTY_NO_ACCESS).unwrap_err(),
        VmmError::InvalidFlags
    );
    let large_argument = MapFlags {
        large_page: true,
        ..RW_FLAGS
    };
    assert_eq!(
        space.map_1g(VA_1G, PA_1G, large_argument).unwrap_err(),
        VmmError::InvalidFlags,
        "the granularity is structural and must not arrive as a flag"
    );
    assert_eq!(space.arena().allocated_count(), baseline);

    // Happy-path baseline inside the adversarial family: one leaf, two
    // fresh tables, covering and interior queries.
    space
        .map_1g(VA_1G, PA_1G, RW_FLAGS)
        .expect("1 GiB map must succeed");
    assert_eq!(space.arena().allocated_count(), baseline + FRESH_1G_TABLES);
    assert_eq!(space.query(VA_1G), Some((PA_1G, leaf_flags)));
    assert_eq!(
        space.query(VA_1G_IN_2M),
        Some((PA_1G, leaf_flags)),
        "an interior 2 MiB address answers with the leaf base"
    );
    assert_eq!(
        space.query(VA_1G + (1u64 << PDPT_SHIFT) - TABLE_FRAME_BYTES),
        Some((PA_1G, leaf_flags)),
        "the last 4 KiB page of the region answers with the leaf base"
    );

    // Double map: refused with byte-identical state.
    let before = snapshot(&space);
    assert_eq!(
        space.map_1g(VA_1G, PA_1G_ALT, RW_FLAGS).unwrap_err(),
        VmmError::DoubleMap,
        "a 1 GiB leaf over a 1 GiB leaf is a double map"
    );
    assert_eq!(snapshot(&space), before, "a refused map writes nothing");

    // Cross-granularity, 1 GiB leaf on top: every finer operation under
    // the leaf is refused and classified.
    assert_eq!(
        space.map_4k(VA_1G_IN_4K, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 4 KiB map under a 1 GiB leaf must be refused"
    );
    assert_eq!(
        space.map_2m(VA_1G_IN_2M, PA_2M, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 2 MiB map under a 1 GiB leaf must be refused"
    );
    assert_eq!(
        space.unmap_4k(VA_1G_IN_4K).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 4 KiB unmap under the leaf names the covering leaf"
    );
    assert_eq!(
        space.unmap_2m(VA_1G_IN_2M).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 2 MiB unmap under the leaf names the covering leaf"
    );
    assert_eq!(
        space.protect(VA_1G_IN_4K, AD_FLAGS).unwrap_err(),
        VmmError::GranularityMismatch,
        "protecting an interior page of a 1 GiB leaf is refused"
    );
    assert_eq!(
        space.query(VA_1G_IN_4K),
        Some((PA_1G, leaf_flags)),
        "every refusal leaves the leaf intact"
    );

    // Permission replacement over the whole leaf: the physical address and
    // the PS bit are preserved; exactly one Protect event is queued.
    let old_flags = space
        .protect(VA_1G, USER_FLAGS)
        .expect("protect over a whole 1 GiB leaf must succeed");
    assert_eq!(old_flags, leaf_flags);
    assert_eq!(space.query(VA_1G), Some((PA_1G, protected_flags)));
    assert_eq!(space.arena().allocated_count(), baseline + FRESH_1G_TABLES);
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_1G);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Protect);

    // Cross-granularity, finer mappings on top: a 1 GiB leaf over occupied
    // finer mappings is refused, and the finer mappings survive.
    space
        .map_4k(VA_1G_NEXT, PA_4K, RW_FLAGS)
        .expect("4 KiB map in the neighboring 1 GiB region");
    assert_eq!(
        space.map_1g(VA_1G_NEXT, PA_1G_ALT, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 1 GiB leaf must not drop an occupied 4 KiB mapping"
    );
    assert_eq!(
        space.unmap_1g(VA_1G_NEXT).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 1 GiB unmap over 4 KiB mappings is refused, not cascaded"
    );
    assert_eq!(space.query(VA_1G_NEXT), Some((PA_4K, RW_FLAGS)));
    space
        .map_2m(VA_1G_NEXT + (1u64 << PD_SHIFT), PA_2M, RW_FLAGS)
        .expect("2 MiB map in the neighboring region");
    assert_eq!(
        space.map_1g(VA_1G_NEXT, PA_1G_ALT, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 1 GiB leaf must not drop an occupied 2 MiB mapping"
    );
    assert_eq!(
        space.unmap_1g(VA_1G_NEXT).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 1 GiB unmap over a 2 MiB mapping is refused, not cascaded"
    );

    // Empty-slot placement: with the PDPT already allocated, a 1 GiB map
    // into a free slot places the leaf with no allocation.
    let pdpt_tables = space.arena().allocated_count();
    space
        .map_1g(VA_1G_THIRD, PA_1G_ALT, RW_FLAGS)
        .expect("a free slot of an existing PDPT takes the leaf");
    assert_eq!(
        space.query(VA_1G_THIRD),
        Some((PA_1G_ALT, leaf_flags)),
        "the empty-slot placement answers with the leaf"
    );
    assert_eq!(
        space.arena().allocated_count(),
        pdpt_tables,
        "the empty-slot placement allocates nothing"
    );
    space.unmap_1g(VA_1G_THIRD).expect("release the third leaf");
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::HugePage);

    // The exact unmap: the mapping back, the accounting to baseline, and
    // exactly one HugePage event.
    let unmapped = space.unmap_1g(VA_1G).expect("1 GiB unmap must succeed");
    assert_eq!(unmapped, (PA_1G, protected_flags));
    assert_eq!(space.query(VA_1G), None);
    assert_eq!(space.query(VA_1G_IN_2M), None);
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_1G_TABLES + FRESH_NEIGHBOR_4K_TABLES,
        "the shared PDPT plus the neighboring page directory and page table stay"
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_1G);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::HugePage);
    assert_eq!(
        space.unmap_1g(VA_1G).unwrap_err(),
        VmmError::NotMapped,
        "unmap of an absent leaf is classified"
    );
    assert_eq!(
        space.unmap_1g(VA_1G_MIS_2M).unwrap_err(),
        VmmError::Unaligned,
        "a 1 GiB unmap needs a 1 GiB-aligned address"
    );
    assert_eq!(
        space.unmap_1g(VA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    space
        .map_1g(VA_1G, PA_1G, RW_FLAGS)
        .expect("remap into the freed slot of the existing PDPT succeeds");

    // Ring-full abort: sixteen 4 KiB unmaps fill the ring, the 1 GiB
    // unmap is refused with byte-identical state, and it succeeds after
    // a drain.
    for step in 0..RING_PAGES {
        let va = VA_1G_THIRD + (step as u64) * TABLE_FRAME_BYTES;
        space
            .map_4k(va, PA_4K + (step as u64) * TABLE_FRAME_BYTES, RW_FLAGS)
            .expect("ring fill map");
    }
    for step in 0..RING_CAPACITY {
        let va = VA_1G_THIRD + (step as u64) * TABLE_FRAME_BYTES;
        space.unmap_4k(va).expect("ring fill unmap");
    }
    assert_eq!(space.tlb().pending_count(), RING_CAPACITY);
    let blocked = VA_1G;
    let before = snapshot(&space);
    assert_eq!(
        space.unmap_1g(blocked).unwrap_err(),
        VmmError::TlbFull,
        "a full ring must abort the 1 GiB unmap before mutation"
    );
    assert_eq!(snapshot(&space), before, "a TlbFull abort mutates nothing");
    assert_eq!(space.query(blocked), Some((PA_1G, leaf_flags)));
    assert_eq!(
        space.tlb().pending_count(),
        RING_CAPACITY,
        "the aborted unmap enqueues nothing"
    );
    let drained = space.drain_tlb(&mut events).expect("full drain");
    assert_eq!(drained, RING_CAPACITY);
    space
        .unmap_1g(blocked)
        .expect("unmap after the drain succeeds");
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.query(blocked), None);
}
