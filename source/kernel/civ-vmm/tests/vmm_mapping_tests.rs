// CEP:FILE: source/kernel/civ-vmm/tests/vmm_mapping_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix part two for the virtual memory manager: the arena matrix (construction validation over garbage backings, zeroing, total exhaustion, double-free classification, LIFO reuse, and mid-walk exhaustion rollback with byte-equality snapshots for both mapping granularities), the 2 MiB large-page matrix (leaf mapping and interior query, cross-granularity overlap refusals in both directions, empty-slot leaf placement in an existing page directory, not-present transition leaves with the structurally-impossible-walk classification, permission replacement preserving the PS bit, and unmap with empty-intermediate release), and the TLB ring matrix (exactly-one-event accounting, FIFO drains, generation discipline, undersized-buffer refusal, and the transactional ring-full abort).
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require the failure paths to dominate; design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation, no use-after-free) make arena exhaustion, cross-granularity overlap, permission replacement over large leaves, and a full invalidation ring the properties that must be pinned before the kernel trusts the mapping boundary.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: garbage caller memory, forged table indices, double frees, granularity-confusion mappings, and unbounded invalidation pressure.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm PageTableArena, AddressSpace 2 MiB operations, protect over both granularities, TlbRing discipline
// CEP:TEST-QUOTA: 3 named scenario families in this file (arena matrix, large-page matrix, TLB matrix) plus 3 in tests/vmm_tests.rs; Kani bounded proofs per src/proofs.rs (6 harnesses); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios; happy paths appear only as round-trip baselines inside adversarial families
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm output recorded in verification/evidence/test-run.log

//! Adversarial tests for the arena, the large-page surface, and the TLB ring.

use civ_vmm::arena::{PageTableArena, ROOT_TABLE_INDEX};
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use civ_vmm::error::VmmError;
use civ_vmm::flags::MapFlags;
use civ_vmm::space::AddressSpace;
use civ_vmm::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Tables in the standard test arena: the root plus enough free tables for
/// two independent 4 KiB walks.
const TEST_TABLES: usize = 8;
/// Tables for the 4 KiB exhaustion scenario: the root plus two of the three
/// tables a deepest 4 KiB walk needs, so the walk fails at the PT level.
const EXHAUST_4K_TABLES: usize = 3;
/// Tables for the 2 MiB exhaustion scenario: the root plus one of the two
/// tables a 2 MiB walk needs, so the walk fails at the PD level.
const EXHAUST_2M_TABLES: usize = 2;
/// Fresh tables one 4 KiB map allocates (PDPT, PD, PT); also the exact-fit
/// arena size above the root for the scrub scenario.
const FIT_4K_TABLES: usize = 3;
/// Fresh tables one 2 MiB map allocates (PDPT, PD).
const FRESH_2M_TABLES: u64 = 2;
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;
/// Free tables of a fresh standard arena (every table above the root).
const FREE_AFTER_ROOT: u64 = (TEST_TABLES as u64) - 1;
/// The first allocatable table index (the root is reserved).
const FIRST_ALLOCATED: u32 = 1;
/// One free table.
const ONE_FREE: u64 = 1;
/// Slot index after the free-list link slot.
const SECOND_SLOT: usize = 1;
/// Words of a backing that is not a whole number of tables.
const RAGGED_WORDS: usize = ENTRIES_PER_TABLE - 1;
/// Garbage word used to fill untrusted backings before construction.
const GARBAGE_WORD: u64 = u64::MAX;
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
/// A canonical 4 KiB-aligned page in the low half.
const VA_PAGE: u64 = 0x0000_0000_0000_1000;
/// The next 4 KiB page after VA_PAGE (same page table).
const VA_PAGE_NEXT: u64 = VA_PAGE + TABLE_FRAME_BYTES;
/// A canonical 2 MiB-aligned page in the low half.
const VA_2M: u64 = 0x0000_0000_0040_0000;
/// An interior 4 KiB page of the 2 MiB region at VA_2M.
const VA_2M_INTERIOR: u64 = VA_2M + 0x0010_0000;
/// A 4 KiB-aligned address inside the 2 MiB region (misaligned for 2 MiB).
const VA_2M_MISALIGNED: u64 = VA_2M + TABLE_FRAME_BYTES;
/// An independent 2 MiB region used for the over-4 KiB overlap family.
const VA_2M_ALT: u64 = 0x0000_0000_0080_0000;
/// A 4 KiB page in a third 2 MiB region of the same page directory (the
/// shared-directory witness for the empty-slot placement regression).
const VA_2M_SHARED: u64 = 0x0000_0000_0060_1000;
/// A 2 MiB region used to mint a not-present transition leaf.
const VA_2M_TRANS: u64 = 0x0000_0000_00A0_0000;
/// An interior 4 KiB page of the transition-leaf region.
const VA_2M_TRANS_INTERIOR: u64 = VA_2M_TRANS + 0x0010_0000;
/// A 2 MiB-aligned physical page for the transition leaf.
const PA_2M_TRANS: u64 = 0x0000_0000_00C0_0000;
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
/// Just above the low canonical half: bit 47 set, upper bits clear.
const VA_NON_CANONICAL: u64 = 0x0000_8000_0000_0000;
/// A 4 KiB-aligned physical page above the pool of the standard arena.
const PA_4K: u64 = 0x0000_0000_0001_0000;
/// A 2 MiB-aligned physical page above the pool of the standard arena.
const PA_2M: u64 = 0x0000_0000_0040_0000;
/// A second 2 MiB-aligned physical page (the double-map attempt).
const PA_2M_ALT: u64 = 0x0000_0000_0080_0000;
/// One pending event.
const ONE_PENDING: usize = 1;
/// Two pending events.
const TWO_PENDING: usize = 2;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// Index of the second event in a drained buffer.
const SECOND_EVENT: usize = 1;
/// Generation after exactly one non-empty drain.
const ONE_GENERATION: u64 = 1;
/// Generation after exactly two non-empty drains.
const TWO_GENERATIONS: u64 = 2;
/// Generation after exactly three non-empty drains.
const THREE_GENERATIONS: u64 = 3;
/// Generation after exactly four non-empty drains.
const FOUR_GENERATIONS: u64 = 4;
/// Pages mapped for the ring-full family: the ring capacity plus the one
/// whose unmap must be refused while the ring is full.
const RING_PAGES: usize = RING_CAPACITY + 1;
/// Offset of the blocked page inside the ring-fill family.
const BLOCKED_PAGE: usize = RING_CAPACITY;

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

/// Builds an arena over a leaked garbage-filled backing.
// CEP:WHAT: Builds a fresh arena over untrusted nonzero memory.
// CEP:WHY: The construction zeroing pass is only observable when the caller memory starts nonzero.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(words) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm arena matrix.
fn garbage_arena(tables: usize) -> PageTableArena<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![GARBAGE_WORD; words].into_boxed_slice());
    PageTableArena::new(backing).expect("garbage arena must still be valid")
}

/// Copies the whole backing for byte-equality transactionality asserts.
// CEP:WHAT: Backing snapshot helper.
// CEP:WHY: Transactionality properties compare every table word across a refused operation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(words) per snapshot.
// CEP:EVIDENCE: cargo test -p civ-vmm transactional suites.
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
// CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix.
fn drain_buffer() -> [TlbEvent; RING_CAPACITY] {
    [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY]
}

#[test]
// CEP:ID: MEM-c04
// CEP:WHAT: Exercises the page-table arena matrix: construction refusals (empty and ragged backings), zeroing of garbage caller memory, exact accounting through total exhaustion and release, root and range and double-free refusals, LIFO reuse, mid-walk exhaustion rollback with byte-equality snapshots for both mapping granularities, and the scrub of released intermediates.
// CEP:WHY: design.md 4.5 no use-after-free, no double-free, and no invalid page-table entry: the arena is the table authority, so its refusals, its accounting, its rollback on exhaustion, and its scrub-on-release must be pinned (standards 61.1 adversarial dominance).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard eight-table arena plus dedicated small arenas for the exhaustion scenarios.
// CEP:COST: O(words) snapshots per refusal; O(words) scans per exhaustion pass.
// CEP:EVIDENCE: cargo test -p civ-vmm test_arena_matrix; results recorded in verification/evidence/test-run.log.
fn test_arena_matrix() {
    let mut empty: [u64; 0] = [];
    assert_eq!(
        PageTableArena::new(&mut empty).unwrap_err(),
        VmmError::InvalidArgument,
        "an empty backing must be refused"
    );
    let mut ragged = [GARBAGE_WORD; RAGGED_WORDS];
    assert_eq!(
        PageTableArena::new(&mut ragged).unwrap_err(),
        VmmError::InvalidArgument,
        "a backing that is not whole tables must be refused"
    );

    let mut arena = garbage_arena(TEST_TABLES);
    assert_eq!(arena.table_count(), TEST_TABLES as u32);
    assert_eq!(arena.allocated_count(), ROOT_ALLOCATED);
    assert_eq!(arena.free_popcount(), FREE_AFTER_ROOT);
    for (index, word) in arena.backing().iter().enumerate() {
        if *word != EMPTY_ENTRY {
            assert_eq!(
                index % ENTRIES_PER_TABLE,
                0,
                "after construction only free-list links may be nonzero"
            );
        }
    }

    let mut pops: u64 = 0;
    while let Ok(index) = arena.alloc_table() {
        let base = index as usize * ENTRIES_PER_TABLE;
        assert_eq!(
            arena.backing()[base],
            EMPTY_ENTRY,
            "the link slot is cleared"
        );
        assert_eq!(
            arena.backing()[base + SECOND_SLOT],
            EMPTY_ENTRY,
            "a handed-out table is zero"
        );
        assert_eq!(
            arena.allocated_count() + arena.free_popcount(),
            TEST_TABLES as u64
        );
        pops += 1;
    }
    assert_eq!(pops, FREE_AFTER_ROOT, "every free table pops exactly once");
    assert_eq!(arena.allocated_count(), TEST_TABLES as u64);
    assert_eq!(arena.free_popcount(), 0);
    assert!(matches!(arena.alloc_table(), Err(VmmError::ArenaExhausted)));
    for word in arena.backing() {
        assert_eq!(
            *word, EMPTY_ENTRY,
            "an exhausted arena carries no link words"
        );
    }

    assert_eq!(
        arena.free_table(ROOT_TABLE_INDEX).unwrap_err(),
        VmmError::InvalidArgument,
        "the reserved root cannot be released"
    );
    assert_eq!(
        arena.free_table(arena.table_count()).unwrap_err(),
        VmmError::InvalidArgument,
        "an out-of-range index cannot be released"
    );
    arena
        .free_table(FIRST_ALLOCATED)
        .expect("release must succeed");
    assert_eq!(
        arena.allocated_count(),
        TEST_TABLES as u64 - 1,
        "release returns the table to accounting"
    );
    assert_eq!(arena.free_popcount(), ONE_FREE);
    assert_eq!(
        arena.free_table(FIRST_ALLOCATED).unwrap_err(),
        VmmError::TableNotAllocated,
        "a second release of the same table is a classified double free"
    );
    let reused = arena.alloc_table().expect("realloc after release");
    assert_eq!(reused, FIRST_ALLOCATED, "the free list is LIFO");
    for offset in 0..ENTRIES_PER_TABLE {
        assert_eq!(
            arena.backing()[(reused as usize) * ENTRIES_PER_TABLE + offset],
            EMPTY_ENTRY,
            "a reallocated table is scrubbed"
        );
    }

    let mut space = build_space(EXHAUST_4K_TABLES);
    let before = snapshot(&space);
    assert_eq!(
        space.map_4k(VA_PAGE, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::ArenaExhausted,
        "a walk deeper than the free tables must exhaust"
    );
    assert_eq!(
        snapshot(&space),
        before,
        "a 4 KiB exhaustion must roll back every fresh table"
    );
    assert_eq!(space.arena().allocated_count(), ROOT_ALLOCATED);
    assert_eq!(space.query(VA_PAGE), None);

    let mut space = build_space(EXHAUST_2M_TABLES);
    let before = snapshot(&space);
    assert_eq!(
        space.map_2m(VA_2M, PA_2M, RW_FLAGS).unwrap_err(),
        VmmError::ArenaExhausted,
        "a 2 MiB walk deeper than the free tables must exhaust"
    );
    assert_eq!(
        snapshot(&space),
        before,
        "a 2 MiB exhaustion must roll back every fresh table"
    );
    assert_eq!(space.arena().allocated_count(), ROOT_ALLOCATED);
    assert_eq!(space.query(VA_2M), None);

    let mut space = build_space(FIT_4K_TABLES + 1);
    space
        .map_4k(VA_PAGE, PA_4K, RW_FLAGS)
        .expect("map on the exact-fit arena");
    space
        .unmap_4k(VA_PAGE)
        .expect("unmap must release every intermediate");
    assert_eq!(space.arena().allocated_count(), ROOT_ALLOCATED);
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        (FIT_4K_TABLES + 1) as u64
    );
    for (index, word) in space.arena().backing().iter().enumerate() {
        if *word != EMPTY_ENTRY {
            assert_eq!(
                index % ENTRIES_PER_TABLE,
                0,
                "released tables are scrubbed; only free-list links survive"
            );
        }
    }
}

#[test]
// CEP:ID: MEM-c05
// CEP:WHAT: Exercises the 2 MiB large-page matrix: leaf mapping with accounting and interior-address query, double-map refusal, 4 KiB under a leaf and 2 MiB over occupied 4 KiB mappings refused in both directions, unmap_4k under a leaf classified, empty-slot leaf placement in an existing page directory (the shared-directory regression), a not-present transition leaf minted and classified with InvalidEntry from the 4 KiB surface, protect over a leaf preserving the physical address and the PS bit, and unmap_2m with empty-intermediate release and exactly one LargePage invalidation.
// CEP:WHY: design.md 4.2 huge-page management and 4.5 no unauthorized mapping: the two granularities must stay unambiguous (no split leaves, no hidden 4 KiB mappings, no permission change that silently demotes a large page), and each refusal must leave byte-identical state (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard eight-table arena.
// CEP:COST: O(words) snapshot comparisons per refusal.
// CEP:EVIDENCE: cargo test -p civ-vmm test_large_page_matrix; results recorded in verification/evidence/test-run.log.
fn test_large_page_matrix() {
    let mut space = build_space(TEST_TABLES);
    let baseline = space.arena().allocated_count();
    let mut leaf_flags = RW_FLAGS;
    leaf_flags.large_page = true;

    space
        .map_2m(VA_2M, PA_2M, RW_FLAGS)
        .expect("2 MiB map must succeed");
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES,
        "a 2 MiB map allocates PDPT and PD only"
    );
    assert_eq!(space.query(VA_2M), Some((PA_2M, leaf_flags)));
    assert_eq!(
        space.query(VA_2M_INTERIOR),
        Some((PA_2M, leaf_flags)),
        "an interior 4 KiB address answers with the leaf base"
    );

    let before = snapshot(&space);
    assert_eq!(
        space.map_2m(VA_2M, PA_2M_ALT, RW_FLAGS).unwrap_err(),
        VmmError::DoubleMap,
        "a 2 MiB leaf over a 2 MiB leaf is a double map"
    );
    assert_eq!(snapshot(&space), before, "a refused map writes nothing");

    assert_eq!(
        space.map_4k(VA_2M_INTERIOR, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 4 KiB map under a 2 MiB leaf must be refused"
    );
    assert_eq!(
        space.query(VA_2M_INTERIOR),
        Some((PA_2M, leaf_flags)),
        "a refused split must leave the leaf intact"
    );
    assert_eq!(
        space.unmap_4k(VA_2M_INTERIOR).unwrap_err(),
        VmmError::GranularityMismatch,
        "unmap_4k under a 2 MiB leaf must name the covering leaf"
    );

    let old_flags = space
        .protect(VA_2M, USER_FLAGS)
        .expect("protect over a whole 2 MiB leaf must succeed");
    assert_eq!(old_flags, leaf_flags, "protect returns the old leaf flags");
    let mut protected = USER_FLAGS;
    protected.large_page = true;
    assert_eq!(
        space.query(VA_2M),
        Some((PA_2M, protected)),
        "protect must preserve the physical address and the PS bit"
    );
    assert_eq!(space.query(VA_2M_INTERIOR), Some((PA_2M, protected)));
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_2M_TABLES,
        "protect allocates nothing"
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    let mut events = drain_buffer();
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Protect);

    let unmapped = space.unmap_2m(VA_2M).expect("2 MiB unmap must succeed");
    assert_eq!(
        unmapped,
        (PA_2M, protected),
        "unmap returns the exact mapping"
    );
    assert_eq!(space.query(VA_2M), None);
    assert_eq!(
        space.arena().allocated_count(),
        baseline,
        "unmap_2m releases every empty intermediate"
    );
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_2M);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::LargePage);

    assert_eq!(
        space.unmap_2m(VA_2M).unwrap_err(),
        VmmError::NotMapped,
        "unmap of an absent leaf is classified"
    );
    assert_eq!(
        space.unmap_2m(VA_2M_MISALIGNED).unwrap_err(),
        VmmError::Unaligned,
        "a 2 MiB unmap needs a 2 MiB-aligned address"
    );
    assert_eq!(
        space.unmap_2m(VA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );

    space
        .map_4k(VA_2M_ALT, PA_4K, RW_FLAGS)
        .expect("4 KiB map in the alternate region");
    assert_eq!(
        space.map_2m(VA_2M_ALT, PA_2M, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 2 MiB leaf must not drop occupied 4 KiB mappings"
    );
    assert_eq!(
        space.query(VA_2M_ALT),
        Some((PA_4K, RW_FLAGS)),
        "a refused promotion leaves the 4 KiB mappings intact"
    );
    assert_eq!(
        space.unmap_2m(VA_2M_ALT).unwrap_err(),
        VmmError::GranularityMismatch,
        "unmap_2m over 4 KiB mappings is refused, not cascaded"
    );
    space.unmap_4k(VA_2M_ALT).expect("unmap the 4 KiB page");
    space
        .map_2m(VA_2M_ALT, PA_2M, RW_FLAGS)
        .expect("2 MiB map over a fully unmapped region");
    assert_eq!(space.query(VA_2M_ALT), Some((PA_2M, leaf_flags)));

    // Empty-slot placement regression: with the page directory already
    // allocated (the 2 MiB leaf above plus a 4 KiB page in another slot of
    // the same directory), a 2 MiB map into a free slot must place the leaf
    // directly; an empty slot is the normal state, not a structurally
    // impossible entry.
    space
        .map_4k(VA_2M_SHARED, PA_4K, RW_FLAGS)
        .expect("4 KiB page in a second slot of the same page directory");
    let shared_directory_tables = space.arena().allocated_count();
    space
        .map_2m(VA_2M, PA_2M_ALT, RW_FLAGS)
        .expect("a free slot of an existing page directory takes the leaf");
    assert_eq!(
        space.query(VA_2M),
        Some((PA_2M_ALT, leaf_flags)),
        "the empty-slot placement answers with the leaf"
    );
    assert_eq!(
        space.query(VA_2M_INTERIOR),
        Some((PA_2M_ALT, leaf_flags)),
        "the interior of the placed leaf resolves to its base"
    );
    assert_eq!(
        space.arena().allocated_count(),
        shared_directory_tables,
        "the empty-slot placement allocates nothing"
    );

    // A not-present 2 MiB leaf is a legal minted transition encoding
    // (map_2m applies the PS bit to the validated argument flags). The 4
    // KiB surface must classify a walk into it with InvalidEntry instead
    // of descending through a structurally impossible intermediate.
    let mut transition_leaf = TRANSITION_FLAGS;
    transition_leaf.large_page = true;
    space
        .map_2m(VA_2M_TRANS, PA_2M_TRANS, TRANSITION_FLAGS)
        .expect("a not-present 2 MiB leaf is a legal transition encoding");
    assert_eq!(
        space.query(VA_2M_TRANS),
        Some((PA_2M_TRANS, transition_leaf)),
        "the transition leaf answers with its base and PS bit"
    );
    let before_transition = snapshot(&space);
    assert_eq!(
        space
            .map_4k(VA_2M_TRANS_INTERIOR, PA_4K, RW_FLAGS)
            .unwrap_err(),
        VmmError::InvalidEntry,
        "a 4 KiB walk into a not-present leaf is structurally impossible"
    );
    assert_eq!(
        space.unmap_4k(VA_2M_TRANS_INTERIOR).unwrap_err(),
        VmmError::InvalidEntry,
        "a 4 KiB unmap into a not-present leaf is structurally impossible"
    );
    assert_eq!(
        snapshot(&space),
        before_transition,
        "the refused walks mutate nothing"
    );
    assert_eq!(
        space.query(VA_2M_SHARED),
        Some((PA_4K, RW_FLAGS)),
        "the neighboring 4 KiB mapping stays intact across the refusals"
    );
    let transition_unmapped = space
        .unmap_2m(VA_2M_TRANS)
        .expect("a transition leaf unmaps exactly like a present one");
    assert_eq!(
        transition_unmapped,
        (PA_2M_TRANS, transition_leaf),
        "the transition unmap returns the exact minted mapping"
    );
    assert_eq!(space.query(VA_2M_TRANS), None);
    // Two events are pending here: the earlier unmap of the alternate 4 KiB
    // page and the transition-leaf unmap; the drain must return them in
    // FIFO order with the right reasons.
    assert_eq!(space.tlb().pending_count(), TWO_PENDING);
    let mut events = drain_buffer();
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), TWO_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_2M_ALT);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);
    assert_eq!(events[SECOND_EVENT].va, VA_2M_TRANS);
    assert_eq!(events[SECOND_EVENT].kind, TlbEventKind::LargePage);
}

#[test]
// CEP:ID: MEM-c06
// CEP:WHAT: Exercises the TLB invalidation ring matrix: fresh-state counts, map-queues-nothing, exactly one event per unmap and protect with the right reason, FIFO drain order, one generation bump per non-empty drain only, the undersized-buffer refusal draining nothing, and the ring-full abort of unmap with byte-equality state preservation until a drain frees the ring.
// CEP:WHY: design.md 4.5 no stale mapping after required invalidation: the queued event is the model of the required invalidation, so the exactly-one-event accounting, the atomic batch drain, and the fail-closed full-ring abort are the properties that make a stale mapping without a queued event impossible through this API (standards 61.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard eight-table arena; ring capacity 16 from the crate constant.
// CEP:COST: O(words) snapshot comparison for the ring-full abort.
// CEP:EVIDENCE: cargo test -p civ-vmm test_tlb_ring_matrix; results recorded in verification/evidence/test-run.log.
fn test_tlb_ring_matrix() {
    let mut space = build_space(TEST_TABLES);
    assert_eq!(space.tlb().pending_count(), 0);
    assert_eq!(space.tlb().generation(), 0);
    space.map_4k(VA_PAGE, PA_4K, RW_FLAGS).expect("fresh map");
    assert_eq!(space.tlb().pending_count(), 0, "a fresh map queues nothing");

    space.unmap_4k(VA_PAGE).expect("unmap must succeed");
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    let mut events = drain_buffer();
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_PAGE);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);
    assert_eq!(space.tlb().generation(), ONE_GENERATION);
    assert_eq!(space.drain_tlb(&mut events).expect("empty drain"), 0);
    assert_eq!(
        space.tlb().generation(),
        ONE_GENERATION,
        "an empty drain completes no shootdown batch"
    );

    space.map_4k(VA_PAGE, PA_4K, RW_FLAGS).expect("first page");
    space
        .map_4k(VA_PAGE_NEXT, PA_2M, RW_FLAGS)
        .expect("second page");
    space.unmap_4k(VA_PAGE).expect("first unmap");
    space.unmap_4k(VA_PAGE_NEXT).expect("second unmap");
    assert_eq!(space.tlb().pending_count(), TWO_PENDING);
    let mut small = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; ONE_PENDING];
    assert_eq!(
        space.drain_tlb(&mut small).unwrap_err(),
        VmmError::InvalidArgument,
        "an undersized buffer must drain nothing"
    );
    assert_eq!(space.tlb().pending_count(), TWO_PENDING);
    assert_eq!(space.tlb().generation(), ONE_GENERATION);
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), TWO_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_PAGE, "drain must be FIFO");
    assert_eq!(events[SECOND_EVENT].va, VA_PAGE_NEXT, "drain must be FIFO");
    assert_eq!(space.tlb().generation(), TWO_GENERATIONS);

    space.map_2m(VA_2M, PA_2M, RW_FLAGS).expect("2 MiB map");
    assert_eq!(space.tlb().pending_count(), 0, "mapping queues nothing");
    space.unmap_2m(VA_2M).expect("2 MiB unmap");
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.drain_tlb(&mut events).expect("drain"), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_2M);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::LargePage);
    assert_eq!(space.tlb().generation(), THREE_GENERATIONS);

    for step in 0..RING_PAGES {
        let va = VA_PAGE + (step as u64) * TABLE_FRAME_BYTES;
        space.map_4k(va, PA_4K, RW_FLAGS).expect("ring fill map");
    }
    for step in 0..RING_CAPACITY {
        let va = VA_PAGE + (step as u64) * TABLE_FRAME_BYTES;
        space.unmap_4k(va).expect("ring fill unmap");
    }
    assert_eq!(space.tlb().pending_count(), RING_CAPACITY);
    let blocked_va = VA_PAGE + (BLOCKED_PAGE as u64) * TABLE_FRAME_BYTES;
    let before = snapshot(&space);
    assert_eq!(
        space.unmap_4k(blocked_va).unwrap_err(),
        VmmError::TlbFull,
        "a full ring must abort the unmap before mutation"
    );
    assert_eq!(
        snapshot(&space),
        before,
        "a TlbFull abort must mutate nothing"
    );
    assert_eq!(
        space.query(blocked_va),
        Some((PA_4K, RW_FLAGS)),
        "the blocked page stays mapped"
    );
    assert_eq!(
        space.tlb().pending_count(),
        RING_CAPACITY,
        "the aborted unmap enqueues nothing"
    );
    let drained = space.drain_tlb(&mut events).expect("full drain");
    assert_eq!(drained, RING_CAPACITY);
    assert_eq!(events[FIRST_EVENT].va, VA_PAGE, "drain must be FIFO");
    assert_eq!(space.tlb().generation(), FOUR_GENERATIONS);
    space
        .unmap_4k(blocked_va)
        .expect("unmap after the drain must succeed");
    assert_eq!(space.tlb().pending_count(), ONE_PENDING);
    assert_eq!(space.query(blocked_va), None);
}
