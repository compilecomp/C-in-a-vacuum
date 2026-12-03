// CEP:FILE: source/kernel/civ-vmm/src/proofs_huge.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the huge-page neutrality surface (ticket CEP-100): split neutrality for both coarse granularities (the same cumulative translation and permissions before and after, against an independent stride oracle) and the split-then-coalesce round trip returning the exact original leaf at both granularities with accounting and event discipline; the transactionality harnesses live in proofs_huge_txn.rs.
// CEP:WHY: design.md 4.5 obligations and standards 54.1 require the neutrality claims of split and coalesce to be discharged mechanically over symbolic inputs: the neutrality property (a split or coalesce grants or hides no reachability) is exactly the crate's invariant 8, with the stride oracle computed independently in each harness.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas (2048 backing words) fit the deepest huge-page sequence (the root plus the two intermediates a 2 MiB map allocates plus the split's child table; a 1 GiB map allocates one fewer intermediate); symbolic virtual addresses span the canonical aligned space of the operation's class; symbolic physical addresses span the encodable window above the pool; symbolic flags span the validated set (generator in proofs.rs); the 512-entry fill and scan loops of the engines are covered by the per-harness unwind bound 2100, the same bound that covers the 2048-word arena-construction pass; the ring-full harness fills the ring through the crate-internal TlbRing enqueue (the same ring the operations use), which models the 16-event pending state without 16 prior walks; bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the split and coalesce matrices, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full canonical address space, the full in-window above-pool physical space, and the full flag space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single-operation and split/coalesce round-trip sequences, 16-event ring; unbounded sequences, arenas beyond four tables, and multiprocessor interleavings are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial split and coalesce matrices (MEM-c16, MEM-c17).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the huge-page split and coalesce surface.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::{is_canonical, HUGE_PAGE_OFFSET_MASK, LARGE_FRAME_BYTES, LARGE_PAGE_OFFSET_MASK};
use crate::arena::PageTableArena;
use crate::entry::{ADDRESS_MASK, EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::proofs::symbolic_flags;
use crate::space::AddressSpace;
use crate::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Arena size for every harness: the root plus the three tables of the
/// deepest huge-page sequence (two intermediates plus the split's child).
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// Fresh tables a first 2 MiB map allocates in 4-level mode (PDPT and PD).
const FRESH_TABLES_PER_2M_MAP: u64 = 2;
/// Fresh tables a first 1 GiB map allocates in 4-level mode (the PDPT; the
/// leaf sits directly in it).
const FRESH_TABLES_PER_1G_MAP: u64 = 1;
/// One additional fresh table a split allocates (the child table).
const SPLIT_FRESH_TABLES: u64 = 1;
/// A canonical, 2 MiB-aligned and 1 GiB-aligned base above the pool.
const PROOF_BASE: u64 = 0x0000_0040_0000_0000;
/// Offset factor of the last child of a split (the 512th entry).
const LAST_CHILD_INDEX: u64 = (ENTRIES_PER_TABLE - 1) as u64;
/// Offset factor of a middle child of a split.
const MIDDLE_CHILD_INDEX: u64 = (ENTRIES_PER_TABLE as u64) / 2;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// Index of the second event in a drained buffer.
const SECOND_EVENT: usize = 1;
/// One pending event.
const SINGLE_EVENT: usize = 1;
/// Two pending events (a split followed by a coalesce).
const TWO_EVENTS: usize = 2;

/// Harness: splitting a symbolic 2 MiB leaf preserves the cumulative
/// translation and permissions. The covering query at the base and at the
/// first, middle, and last interior pages answers with the oracle's
/// `pa + offset` and the leaf's flags with the PS bit cleared, the arena
/// accounting grows by exactly the one fresh child table, and exactly one
/// Split event naming the leaf's base is pending.
///
/// Property (crate invariant 8, split neutrality): a split grants or hides
/// no reachability.
///
/// Model bound: four-table arena; symbolic canonical 2 MiB-aligned va,
/// in-window above-pool 2 MiB-aligned pa, validated flags.
// CEP:ID: MEM-b17
// CEP:WHAT: Kani harness proving the 2 MiB split is neutral: the interior queries equal an independent stride oracle, permissions are preserved with the PS placement moved to the page-table level, accounting gains exactly one table, and exactly one Split event is queued.
// CEP:WHY: ticket CEP-100; design.md 4.5 no unauthorized mapping; the stride oracle (base plus index times the 4 KiB stride, computed in the harness) shares no code with the split engine, so the equivalence is an independent check.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the alignment assumptions keep every harness-side va and pa addition inside u64 (a 2 MiB-aligned u64 plus at most 2 MiB minus 4 KiB cannot overflow).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_split_leaf_2m_neutral; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_split_leaf_2m_neutral() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & LARGE_PAGE_OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume((pa & LARGE_PAGE_OFFSET_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_2m(va, pa, flags).unwrap();
    assert_eq!(space.query(va), Some((pa, leaf_of(flags))));

    space.split_leaf_2m(va).unwrap();
    let mut child_flags = flags;
    child_flags.large_page = false;
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_TABLES_PER_2M_MAP + SPLIT_FRESH_TABLES
    );
    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);

    // The independent stride oracle: query at the base, first, middle, and
    // last child of the split range.
    let base_offset = 0;
    let first_offset = TABLE_FRAME_BYTES;
    let middle_offset = MIDDLE_CHILD_INDEX * TABLE_FRAME_BYTES;
    let last_offset = LAST_CHILD_INDEX * TABLE_FRAME_BYTES;
    for offset in [base_offset, first_offset, middle_offset, last_offset] {
        let oracle_pa = pa + offset;
        assert_eq!(
            space.query(va + offset),
            Some((oracle_pa, child_flags)),
            "the split must preserve the cumulative translation"
        );
    }
}

/// Harness: splitting a symbolic 1 GiB leaf preserves the cumulative
/// translation and permissions. The covering query at the base and at the
/// first, middle, and last 2 MiB interior boundaries answers with the
/// oracle's `pa + offset` and the leaf's flags with the PS bit kept set at
/// the page-directory level, the arena accounting grows by exactly the one
/// fresh child table, and exactly one Split event naming the leaf's base
/// is pending.
///
/// Property (crate invariant 8, split neutrality at the 1 GiB class).
///
/// Model bound: four-table arena; symbolic canonical 1 GiB-aligned va,
/// in-window above-pool 1 GiB-aligned pa, validated flags.
// CEP:ID: MEM-b18
// CEP:WHAT: Kani harness proving the 1 GiB split is neutral: the interior queries equal an independent 2 MiB stride oracle, permissions are preserved with the PS placement moved to the page-directory level, accounting gains exactly one table, and exactly one Split event is queued.
// CEP:WHY: ticket CEP-100; design.md 4.5 no unauthorized mapping; the oracle is computed independently in the harness.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the alignment assumptions keep every harness-side va and pa addition inside u64 (a 1 GiB-aligned in-window value plus at most 1 GiB minus 2 MiB cannot overflow).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_split_leaf_1g_neutral; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_split_leaf_1g_neutral() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & HUGE_PAGE_OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume((pa & HUGE_PAGE_OFFSET_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_1g(va, pa, flags).unwrap();
    assert_eq!(space.query(va), Some((pa, leaf_of(flags))));

    space.split_leaf_1g(va).unwrap();
    let mut child_flags = flags;
    child_flags.large_page = true;
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_TABLES_PER_1G_MAP + SPLIT_FRESH_TABLES
    );
    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);

    // The independent 2 MiB stride oracle.
    let base_offset = 0;
    let first_offset = LARGE_FRAME_BYTES;
    let middle_offset = MIDDLE_CHILD_INDEX * LARGE_FRAME_BYTES;
    let last_offset = LAST_CHILD_INDEX * LARGE_FRAME_BYTES;
    for offset in [base_offset, first_offset, middle_offset, last_offset] {
        let oracle_pa = pa + offset;
        assert_eq!(
            space.query(va + offset),
            Some((oracle_pa, child_flags)),
            "the split must preserve the cumulative translation"
        );
    }
}

/// Harness: the split-then-coalesce round trip at 2 MiB returns the exact
/// original leaf. After `map_2m`, `split_leaf_2m`, and
/// `coalesce_pages_2m`, the covering query equals the pre-split answer,
/// the accounting returns to the post-map value (the child table is
/// folded back), and the two queued events arrive in FIFO order as one
/// Split then one Coalesce.
///
/// Property (crate invariant 8, round-trip neutrality): the demotion and
/// promotion pair is an identity on the covering translation.
///
/// Model bound: four-table arena; symbolic canonical 2 MiB-aligned va,
/// in-window above-pool 2 MiB-aligned pa, validated flags.
// CEP:ID: MEM-b19
// CEP:WHAT: Kani harness proving the 2 MiB split-then-coalesce round trip: the covering query and accounting return to the post-map state and the two events arrive in FIFO order with the right reasons.
// CEP:WHY: ticket CEP-100; design.md 4.5 no unauthorized mapping and resource accounting; the round trip is the strongest bounded form of the neutrality pair (what one operation unmakes, the other must remake exactly).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_split_coalesce_roundtrip_neutral; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_split_coalesce_roundtrip_neutral() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & LARGE_PAGE_OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume((pa & LARGE_PAGE_OFFSET_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_2m(va, pa, flags).unwrap();
    let original = space.query(va);
    let after_map = space.arena().allocated_count();

    space.split_leaf_2m(va).unwrap();
    let coalesced = space.coalesce_pages_2m(va).unwrap();
    assert_eq!(
        coalesced,
        (pa, leaf_of(flags)),
        "the coalesce must return the original leaf's mapping"
    );
    assert_eq!(
        space.query(va),
        original,
        "the round trip must restore the exact covering translation"
    );
    assert_eq!(
        space.arena().allocated_count(),
        after_map,
        "the folded child table returns to the free list"
    );
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_TABLES_PER_2M_MAP
    );
    assert_eq!(space.tlb().pending_count(), TWO_EVENTS);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), TWO_EVENTS);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);
    assert_eq!(events[SECOND_EVENT].va, va);
    assert_eq!(events[SECOND_EVENT].kind, TlbEventKind::Coalesce);
}

/// Harness: the split-then-coalesce round trip at 1 GiB returns the exact
/// original leaf. After `map_1g`, `split_leaf_1g`, and
/// `coalesce_pages_1g`, the covering query equals the pre-split answer,
/// the accounting returns to the post-map value, and the two queued
/// events arrive in FIFO order as one Split then one Coalesce.
///
/// Property (crate invariant 8, round-trip neutrality at the 1 GiB class).
///
/// Model bound: four-table arena; symbolic canonical 1 GiB-aligned va,
/// in-window above-pool 1 GiB-aligned pa, validated flags.
// CEP:ID: MEM-b20
// CEP:WHAT: Kani harness proving the 1 GiB split-then-coalesce round trip: the covering query and accounting return to the post-map state and the two events arrive in FIFO order with the right reasons.
// CEP:WHY: ticket CEP-100; design.md 4.5 no unauthorized mapping and resource accounting; the 1 GiB round trip exercises the PD-level leaf children of the split and the PDPT-level leaf the coalesce mints.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_split_1g_coalesce_roundtrip_neutral; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_split_1g_coalesce_roundtrip_neutral() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & HUGE_PAGE_OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume((pa & HUGE_PAGE_OFFSET_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_1g(va, pa, flags).unwrap();
    let original = space.query(va);
    let after_map = space.arena().allocated_count();

    space.split_leaf_1g(va).unwrap();
    let coalesced = space.coalesce_pages_1g(va).unwrap();
    assert_eq!(coalesced, (pa, leaf_of(flags)));
    assert_eq!(space.query(va), original);
    assert_eq!(space.arena().allocated_count(), after_map);
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    assert_eq!(space.tlb().pending_count(), TWO_EVENTS);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), TWO_EVENTS);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Split);
    assert_eq!(events[SECOND_EVENT].va, va);
    assert_eq!(events[SECOND_EVENT].kind, TlbEventKind::Coalesce);
}

/// Builds the leaf-view of a validated flag set (the PS marker set).
// CEP:WHAT: Harness-local leaf flag helper.
// CEP:WHY: The map_2m and map_1g operations set the PS bit structurally, so the query answers carry it; the helper names that once.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: The input flags pass validate.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo kani -p civ-vmm huge harnesses.
pub(crate) fn leaf_of(flags: MapFlags) -> MapFlags {
    let mut leaf = flags;
    leaf.large_page = true;
    leaf
}
