// CEP:FILE: source/kernel/civ-vmm/tests/vmm_levels_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the LA57 and levels surface (ticket CEP-99): the 57-bit canonicality boundary matrix (the low-57 ceiling, the bit-56 crossover, the upper-57 floor and ceiling, and the 48-implies-57 partition with the strict difference class), the CR4 mode-detection matrix (the impossible LA57-without-PAE image, pass-through of uninterpreted bits, both detection results), the per-mode canonicality dispatch of a 5-level space versus a 4-level space at the three leaf granularities, and the five-level walk matrix (map, query, protect, unmap, and empty-intermediate release at 4 KiB, 2 MiB, and 1 GiB granularities through the PML5, plus the PML5-slot isolation property and the 1 GiB overlap classifications in 5-level mode).
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; design.md 4.5 obligations (no unauthorized mapping, no invalid page-table entry) make the 57-bit boundary classes, the contradictory CR4 image, and the fifth-level walk geometry the properties that must be pinned before a 5-level space can be trusted, and ticket CEP-99 names exactly this scope.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: contradictory CR4 images, 57-bit-noncanonical addresses, and cross-PML5-slot aliasing attempts.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm addr.rs LA57 predicates, levels.rs PageLevels and CR4 detection, AddressSpace at both paging modes
// CEP:TEST-QUOTA: 2 named scenario families in this file (LA57 boundary and CR4 detection matrix MEM-c13; five-level walk matrix MEM-c14); Kani harnesses per src/proofs_levels.rs (4 harnesses); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios (boundary classes, contradictory images, cross-slot aliasing); happy paths appear only as round-trip baselines inside adversarial families
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log

//! Adversarial tests for the LA57, CR4-detection, and five-level walk surface.

use civ_vmm::addr::{
    is_canonical, is_canonical_57, PDPT_SHIFT, PD_SHIFT, PML4_SHIFT, PML5_SHIFT, PT_SHIFT,
};
use civ_vmm::arena::PageTableArena;
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE};
use civ_vmm::error::VmmError;
use civ_vmm::flags::MapFlags;
use civ_vmm::levels::{PageLevels, CR4_LA57_BIT, CR4_PAE_BIT};
use civ_vmm::space::AddressSpace;
use civ_vmm::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Tables in the standard test arena: enough for three full five-level
/// 4 KiB walks.
const TEST_TABLES: usize = 16;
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
/// Read-write-present flags with the accessed marker (the legal pre-marked set).
const AD_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: true,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Stride of one PML5 index step (bits 48..=56).
const PML5_STEP: u64 = 1u64 << PML5_SHIFT;
/// Stride of one PML4 index step.
const PML4_STEP: u64 = 1u64 << PML4_SHIFT;
/// Stride of one PDPT index step (also the 1 GiB page size).
const PDPT_STEP: u64 = 1u64 << PDPT_SHIFT;
/// Stride of one PD index step (also the 2 MiB page size).
const PD_STEP: u64 = 1u64 << PD_SHIFT;
/// Stride of one PT index step (also the 4 KiB page size).
const PT_STEP: u64 = 1u64 << PT_SHIFT;
/// The 57-bit low-half ceiling (all bits 0..=56 set).
const CANON_57_LOW_MAX: u64 = (1u64 << 56) - 1;
/// The first address past the 57-bit low half (bit 56 set alone).
const CANON_57_CROSSOVER: u64 = 1u64 << 56;
/// The 57-bit upper-half floor (bits 56..=63 all set).
const CANON_57_HIGH_MIN: u64 = u64::MAX - CANON_57_LOW_MAX;
/// A 57-bit-noncanonical pattern (bit 57 set alone above a clear tail).
const NON_CANON_57: u64 = 1u64 << 57;
/// A 48-bit-noncanonical address (bit 47 set, upper bits clear).
const NON_CANON_48: u64 = 1u64 << 47;
/// A 4 KiB-aligned 5-level-only page (PML5 index 1, everything else clear).
const VA_5L_4K: u64 = PML5_STEP + PT_STEP;
/// A 2 MiB-aligned 5-level-only page (PML5 index 2, PML4 index 1).
const VA_5L_2M: u64 = PML5_STEP * 2 + PML4_STEP + PD_STEP;
/// A 1 GiB-aligned 5-level-only page (PML5 index 1, PML4 index 1, PDPT
/// index 1).
const VA_5L_1G: u64 = PML5_STEP + PML4_STEP + PDPT_STEP;
/// A 4 KiB page in the 48-bit canonical low half (the shared-PML5-slot-0
/// witness).
const VA_4L_4K: u64 = PT_STEP;
/// A 4 KiB-aligned physical page above the pool of the standard arena.
const PA_4K: u64 = 0x0000_0000_0010_0000;
/// A 2 MiB-aligned physical page above the pool.
const PA_2M: u64 = 0x0000_0000_0040_0000;
/// A 1 GiB-aligned physical page above the pool.
const PA_1G: u64 = 0x0000_0004_0000_0000;
/// Fresh tables a first 4 KiB map allocates in 5-level mode.
const FRESH_4K_5L: u64 = 4;
/// Fresh tables a first 2 MiB map allocates in 5-level mode.
const FRESH_2M_5L: u64 = 3;
/// Fresh tables a first 1 GiB map allocates in 5-level mode.
const FRESH_1G_5L: u64 = 2;
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;
/// One pending event.
const ONE_PENDING: usize = 1;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// The impossible CR4 image: LA57 set, PAE clear.
const CR4_LA57_ONLY: u64 = 1u64 << CR4_LA57_BIT;
/// The PAE bit alone (4-level long mode).
const CR4_PAE_ONLY: u64 = 1u64 << CR4_PAE_BIT;
/// LA57 and PAE together (5-level long mode).
const CR4_LA57_PAE: u64 = CR4_LA57_ONLY | CR4_PAE_ONLY;
/// Uninterpreted CR4 bits (bit 0, the VME position) for pass-through.
const CR4_NOISE: u64 = 1;

/// Builds an address space of the given mode over leaked test memory.
// CEP:WHAT: Builds a fresh address space of either paging mode over leaked test memory.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
fn build_space(tables: usize, levels: PageLevels) -> AddressSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    AddressSpace::new_with_levels(
        PageTableArena::new(backing).expect("test arena must be valid"),
        levels,
    )
}

/// Builds a reusable drain buffer of the ring capacity.
// CEP:WHAT: Drain buffer helper.
// CEP:WHY: Every drain scenario needs a capacity-sized event buffer without repeating the initializer.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: The buffer only holds drained events.
// CEP:COST: O(RING_CAPACITY) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
fn drain_buffer() -> [TlbEvent; RING_CAPACITY] {
    [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY]
}

#[test]
// CEP:ID: MEM-c13
// CEP:WHAT: Exercises the LA57 boundary matrix (the 57-bit low-half ceiling and crossover, the upper-half floor and ceiling, mixed tails, and the 48-implies-57 partition with the strict difference class), the CR4 mode-detection matrix (the impossible LA57-without-PAE image, PAE alone, LA57 with PAE, and uninterpreted-bit pass-through), and the per-mode canonicality dispatch of both space modes at 4 KiB, 2 MiB, and 1 GiB arguments.
// CEP:WHY: ticket CEP-99 and design.md 4.5 no unauthorized mapping: the 57-bit rule and the mode dispatch are the only gates that stop a 57-bit-noncanonical address before a PML5 walk, and the CR4 interpretation is the only gate that stops a contradictory register image from selecting the wrong walk depth (standards 61.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 12-table arena for the mode-dispatch family.
// CEP:COST: O(1) per classification; O(words) per arena build.
// CEP:EVIDENCE: cargo test -p civ-vmm test_la57_boundary_and_cr4_matrix; results recorded in verification/evidence/test-run.log.
fn test_la57_boundary_and_cr4_matrix() {
    assert!(is_canonical_57(0));
    assert!(is_canonical_57(CANON_57_LOW_MAX));
    assert!(
        !is_canonical_57(CANON_57_CROSSOVER),
        "bit 56 set with a clear upper tail is not 57-bit canonical"
    );
    assert!(is_canonical_57(CANON_57_HIGH_MIN));
    assert!(is_canonical_57(u64::MAX));
    assert!(
        !is_canonical_57(NON_CANON_57),
        "bit 57 set with a clear tail is not 57-bit canonical"
    );
    assert!(
        !is_canonical_57(CANON_57_HIGH_MIN - 1),
        "just below the upper-57 floor mixes the tail"
    );

    // Partition: 48-bit canonical implies 57-bit canonical; the difference
    // class is exactly the fifth level's extra range.
    for va in [
        0,
        CANON_57_LOW_MAX,
        CANON_57_HIGH_MIN,
        u64::MAX,
        NON_CANON_48,
        NON_CANON_57,
        PML5_STEP,
        VA_5L_2M,
    ] {
        if is_canonical(va) {
            assert!(is_canonical_57(va), "48-bit canonical implies 57-bit");
        }
    }
    assert!(is_canonical_57(PML5_STEP));
    assert!(
        !is_canonical(PML5_STEP),
        "a 57-bit canonical-only address is not 48-bit canonical"
    );

    // CR4 detection matrix.
    assert_eq!(PageLevels::from_la57(false), PageLevels::Four);
    assert_eq!(PageLevels::from_la57(true), PageLevels::Five);
    assert_eq!(PageLevels::from_cr4(0), Ok(PageLevels::Four));
    assert_eq!(PageLevels::from_cr4(CR4_PAE_ONLY), Ok(PageLevels::Four));
    assert_eq!(PageLevels::from_cr4(CR4_NOISE), Ok(PageLevels::Four));
    assert_eq!(
        PageLevels::from_cr4(CR4_LA57_ONLY).unwrap_err(),
        VmmError::InvalidArgument,
        "LA57 without PAE is structurally impossible"
    );
    assert_eq!(PageLevels::from_cr4(CR4_LA57_PAE), Ok(PageLevels::Five));
    assert_eq!(
        PageLevels::from_cr4(CR4_LA57_PAE | CR4_NOISE),
        Ok(PageLevels::Five),
        "uninterpreted bits pass through"
    );
    assert_eq!(PageLevels::from_cr4(u64::MAX), Ok(PageLevels::Five));

    // Per-mode dispatch: a 5-level space accepts both 48-bit canonical and
    // 57-bit canonical addresses and refuses only the 57-bit-noncanonical
    // class; a 4-level space refuses everything the 48-bit rule rejects.
    let mut five = build_space(TEST_TABLES, PageLevels::Five);
    let mut four = build_space(TEST_TABLES, PageLevels::Four);
    assert_eq!(
        five.map_4k(NON_CANON_57, PA_4K, AD_FLAGS).unwrap_err(),
        VmmError::NonCanonical57,
        "a 5-level space refuses the 57-bit-noncanonical class"
    );
    assert_eq!(
        four.map_4k(NON_CANON_57, PA_4K, AD_FLAGS).unwrap_err(),
        VmmError::NonCanonical,
        "a 4-level space names its own class for the same address"
    );
    assert_eq!(
        four.map_4k(NON_CANON_48, PA_4K, AD_FLAGS).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        four.map_2m(VA_5L_2M, PA_2M, AD_FLAGS).unwrap_err(),
        VmmError::NonCanonical,
        "a 4-level space refuses the 5-level-only class at 2 MiB"
    );
    assert_eq!(
        four.map_1g(VA_5L_1G, PA_1G, AD_FLAGS).unwrap_err(),
        VmmError::NonCanonical,
        "a 4-level space refuses the 5-level-only class at 1 GiB"
    );
    assert_eq!(
        five.map_4k(VA_4L_4K, PA_4K, AD_FLAGS).unwrap(),
        (),
        "a 5-level space accepts the 48-bit canonical low half"
    );
    assert_eq!(five.query(VA_4L_4K), Some((PA_4K, AD_FLAGS)));
    assert_eq!(
        five.map_4k(NON_CANON_48, PA_4K + PT_STEP, AD_FLAGS).unwrap(),
        (),
        "bit 47 set with bits 48..=56 clear is 57-bit canonical: a 5-level space accepts the address a 4-level space refuses"
    );
    assert_eq!(five.query(NON_CANON_48), Some((PA_4K + PT_STEP, AD_FLAGS)));
}

#[test]
// CEP:ID: MEM-c14
// CEP:WHAT: Exercises the five-level walk matrix: a 4 KiB map through the PML5 with exact accounting, query, protect, and unmap back to baseline; a 2 MiB map and unmap with the LargePage event and the full intermediate release cascade (PD, PDPT, and the PML4-level table, root excluded); a 1 GiB map and unmap with the HugePage event; the PML5-slot isolation property (two PML5 indices never alias); and the 1 GiB overlap classifications in 5-level mode (map_2m over a 1 GiB leaf refused as Overlap, unmap_2m under it as GranularityMismatch).
// CEP:WHY: ticket CEP-99 and design.md 4.5 no unauthorized mapping and no use-after-free: the fifth level changes the walk depth and the release cascade of every granularity, so the geometry, the accounting, and the event reasons must be pinned in 5-level mode exactly as the 4-level matrix pins them; the 1 GiB classifications pin the coarser covering leaf semantics inside the PML5 (ticket CEP-102).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard 12-table arena.
// CEP:COST: O(words) per arena build; O(1) per walk assertion.
// CEP:EVIDENCE: cargo test -p civ-vmm test_five_level_walk_matrix; results recorded in verification/evidence/test-run.log.
fn test_five_level_walk_matrix() {
    let mut five = build_space(TEST_TABLES, PageLevels::Five);
    let baseline = five.arena().allocated_count();
    assert_eq!(baseline, ROOT_ALLOCATED);
    let mut events = drain_buffer();

    // 4 KiB through the PML5: four fresh tables, exact round trip, and the
    // release cascade returns to baseline.
    five.map_4k(VA_5L_4K, PA_4K, RW_FLAGS)
        .expect("4 KiB map through the PML5");
    assert_eq!(five.arena().allocated_count(), baseline + FRESH_4K_5L);
    assert_eq!(five.query(VA_5L_4K), Some((PA_4K, RW_FLAGS)));
    let old = five
        .protect(VA_5L_4K, AD_FLAGS)
        .expect("protect in Five mode");
    assert_eq!(old, RW_FLAGS);
    assert_eq!(five.query(VA_5L_4K), Some((PA_4K, AD_FLAGS)));
    assert_eq!(five.tlb().pending_count(), ONE_PENDING);
    assert_eq!(five.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_5L_4K);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Protect);
    let unmapped = five.unmap_4k(VA_5L_4K).expect("4 KiB unmap in Five mode");
    assert_eq!(unmapped, (PA_4K, AD_FLAGS));
    assert_eq!(five.query(VA_5L_4K), None);
    assert_eq!(
        five.arena().allocated_count(),
        baseline,
        "the unmap must release the PML4-level, PDPT, PD, and PT tables"
    );
    assert_eq!(five.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);

    // 2 MiB through the PML5: three fresh tables, interior query, the
    // LargePage event, and the release cascade including the PML4-level
    // table.
    five.map_2m(VA_5L_2M, PA_2M, RW_FLAGS)
        .expect("2 MiB map through the PML5");
    assert_eq!(five.arena().allocated_count(), baseline + FRESH_2M_5L);
    let mut leaf_flags = RW_FLAGS;
    leaf_flags.large_page = true;
    assert_eq!(five.query(VA_5L_2M), Some((PA_2M, leaf_flags)));
    assert_eq!(
        five.query(VA_5L_2M + PD_STEP - PT_STEP),
        Some((PA_2M, leaf_flags)),
        "an interior 4 KiB address answers with the leaf base"
    );
    assert_eq!(
        five.unmap_4k(VA_5L_2M + PT_STEP).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 4 KiB unmap under the leaf names the covering leaf"
    );
    let unmapped = five.unmap_2m(VA_5L_2M).expect("2 MiB unmap in Five mode");
    assert_eq!(unmapped, (PA_2M, leaf_flags));
    assert_eq!(five.arena().allocated_count(), baseline);
    assert_eq!(five.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_5L_2M);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::LargePage);

    // 1 GiB through the PML5: two fresh tables, interior query, the
    // HugePage event, and the release cascade.
    five.map_1g(VA_5L_1G, PA_1G, RW_FLAGS)
        .expect("1 GiB map through the PML5");
    assert_eq!(five.arena().allocated_count(), baseline + FRESH_1G_5L);
    let mut huge_flags = RW_FLAGS;
    huge_flags.large_page = true;
    assert_eq!(five.query(VA_5L_1G), Some((PA_1G, huge_flags)));
    assert_eq!(
        five.query(VA_5L_1G + PDPT_STEP - PD_STEP),
        Some((PA_1G, huge_flags)),
        "an interior 2 MiB address answers with the leaf base"
    );
    assert_eq!(
        five.map_2m(VA_5L_1G + PD_STEP, PA_2M, RW_FLAGS)
            .unwrap_err(),
        VmmError::Overlap,
        "a 2 MiB map under a 1 GiB leaf is refused in Five mode"
    );
    assert_eq!(
        five.unmap_2m(VA_5L_1G + PD_STEP).unwrap_err(),
        VmmError::GranularityMismatch,
        "a 2 MiB unmap under a 1 GiB leaf names the covering leaf"
    );
    assert_eq!(
        five.map_4k(VA_5L_1G + PT_STEP, PA_4K, RW_FLAGS)
            .unwrap_err(),
        VmmError::Overlap,
        "a 4 KiB map under a 1 GiB leaf is refused in Five mode"
    );
    let unmapped = five.unmap_1g(VA_5L_1G).expect("1 GiB unmap in Five mode");
    assert_eq!(unmapped, (PA_1G, huge_flags));
    assert_eq!(five.query(VA_5L_1G), None);
    assert_eq!(five.arena().allocated_count(), baseline);
    assert_eq!(five.drain_tlb(&mut events).unwrap(), ONE_PENDING);
    assert_eq!(events[FIRST_EVENT].va, VA_5L_1G);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::HugePage);

    // PML5-slot isolation: two different PML5 indices never alias, and the
    // root slot zero (the 48-bit half) coexists with them.
    five.map_4k(VA_4L_4K, PA_4K, RW_FLAGS)
        .expect("the 48-bit half uses root slot zero");
    five.map_4k(PML5_STEP + PT_STEP, PA_4K + PT_STEP, RW_FLAGS)
        .expect("PML5 index one");
    five.map_4k(PML5_STEP * 2 + PT_STEP, PA_4K + 2 * PT_STEP, RW_FLAGS)
        .expect("PML5 index two");
    assert_eq!(
        five.arena().allocated_count(),
        baseline + FRESH_4K_5L + FRESH_4K_5L + FRESH_4K_5L
    );
    assert_eq!(five.query(VA_4L_4K), Some((PA_4K, RW_FLAGS)));
    assert_eq!(
        five.query(PML5_STEP + PT_STEP),
        Some((PA_4K + PT_STEP, RW_FLAGS))
    );
    assert_eq!(
        five.query(PML5_STEP * 2 + PT_STEP),
        Some((PA_4K + 2 * PT_STEP, RW_FLAGS))
    );
    assert_eq!(
        five.map_2m(PML5_STEP * 2, PA_2M, RW_FLAGS).unwrap_err(),
        VmmError::Overlap,
        "a 2 MiB leaf must not drop the occupied PML5-index-two page"
    );
    assert_eq!(
        five.arena().allocated_count() + five.arena().free_popcount(),
        TEST_TABLES as u64,
        "accounting must never drift"
    );
}
