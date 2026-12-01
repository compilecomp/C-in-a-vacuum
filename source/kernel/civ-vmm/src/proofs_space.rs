// CEP:FILE: source/kernel/civ-vmm/src/proofs_space.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the virtual memory manager's stateful surfaces: the map/unmap inverse with arena accounting returning to baseline and exactly one queued invalidation, double-map transactionality over every backing word, the exactly-one-event TLB invariant across unmap, protect, and failed operations, and the arena accounting invariant across a bounded two-page operation sequence.
// CEP:WHY: design.md 4.5 obligations (mapping correctness, no unauthorized mapping, no stale mapping after required invalidation, resource accounting) must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law), not by review comments; the stateful harnesses observe the whole backing, the accounting counters, and the invalidation ring, which is what makes transactionality and the no-stale-mapping obligation properties rather than review claims.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas (2048 backing words) cover the deepest 4 KiB walk (root plus three fresh tables); symbolic virtual addresses span the full canonical aligned space; symbolic physical addresses span the encodable window above the pool; symbolic flags span the validated set (generator in proofs.rs); per-harness unwind bound 2100 is annotated on every harness and covers the 2048-word arena-construction zeroing pass and the 512-entry release and occupancy loops; bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus the integration matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full canonical address space, the full in-window physical space, and the full flag space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single- and two-page operation sequences, 16-event ring; unbounded sequences, multiprocessor interleavings, and arenas beyond four tables are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial integration matrix.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the address-space and arena surfaces.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::{is_canonical, OFFSET_MASK, PD_SHIFT, PT_SHIFT};
use crate::arena::PageTableArena;
use crate::entry::{ADDRESS_MASK, EMPTY_ENTRY, ENTRIES_PER_TABLE};
use crate::error::VmmError;
use crate::proofs::symbolic_flags;
use crate::space::AddressSpace;
use crate::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Arena size for every harness: the root plus the three tables of the
/// deepest 4 KiB walk.
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// Fresh tables a first 4 KiB map allocates.
const FRESH_TABLES_PER_4K: u64 = 3;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// Index of the second event in a drained buffer.
const SECOND_EVENT: usize = 1;
/// One pending event.
const SINGLE_EVENT: usize = 1;
/// Two pending events (the two-page sequence harness).
const TWO_EVENTS: usize = 2;
/// Generation after exactly two non-empty drains.
const TWO_DRAINS: u64 = 2;

/// Harness: mapping a symbolic page and unmapping it returns the exact
/// (pa, flags) pair, restores the query to absent, returns the arena
/// accounting to the pre-mapping baseline, and leaves exactly one queued
/// invalidation event naming the address.
///
/// Property (crate invariants 2, 3, 4): the map/unmap inverse with exact
/// accounting and no stale mapping without a queued event.
///
/// Model bound: four-table arena; one symbolic page; symbolic canonical
/// aligned va, in-window above-pool pa, and validated flags.
// CEP:ID: MEM-b03
// CEP:WHAT: Kani harness proving the map/unmap inverse: exact (pa, flags) return, query restoration, arena accounting back to baseline, and exactly one queued invalidation.
// CEP:WHY: design.md 4.5 mapping correctness and resource accounting; the inverse property is the observable contract of the mapper and unmapper pair over the full symbolic page space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_map_unmap_inverse; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_map_unmap_inverse() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();

    space.map_4k(va, pa, flags).unwrap();
    assert_eq!(space.query(va), Some((pa, flags)));
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_TABLES_PER_4K
    );
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );

    let unmapped = space.unmap_4k(va).unwrap();
    assert_eq!(unmapped, (pa, flags), "unmap must return the exact mapping");
    assert_eq!(space.query(va), None, "unmap must remove the mapping");
    assert_eq!(
        space.arena().allocated_count(),
        baseline,
        "unmap must free every table the map allocated"
    );
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );

    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    let drained = space.drain_tlb(&mut events).unwrap();
    assert_eq!(drained, SINGLE_EVENT);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);
    assert_eq!(space.tlb().generation(), SINGLE_EVENT as u64);
}

/// Harness: mapping over a present entry fails with DoubleMap and every
/// backing word is unchanged.
///
/// Property (crate invariant 2, transactionality): a refused mapping is
/// byte-identical in state to the state before the attempt.
///
/// Model bound: four-table arena; one mapped page; symbolic second pa and
/// flags.
// CEP:ID: MEM-b04
// CEP:WHAT: Kani harness proving double-map refusal is transactional over every backing word.
// CEP:WHY: design.md 4.5 no unauthorized mapping; a double map that partially wrote or left a fresh table behind would corrupt the hierarchy, so the whole-word comparison pins the strongest form of state preservation.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_double_map_is_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_double_map_is_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_4k(va, pa, flags).unwrap();

    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = space.arena().backing()[index];
    }
    let second_pa: u64 = kani::any();
    kani::assume((second_pa & !ADDRESS_MASK) == 0);
    kani::assume(second_pa >= space.arena().pool_limit());
    let result = space.map_4k(va, second_pa, symbolic_flags());
    assert!(
        matches!(result, Err(VmmError::DoubleMap)),
        "mapping over a present entry must refuse with DoubleMap"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(
            space.arena().backing()[index],
            before[index],
            "a refused map must leave every backing word unchanged"
        );
    }
    assert_eq!(
        space.arena().allocated_count(),
        baseline + FRESH_TABLES_PER_4K
    );
    assert_eq!(space.tlb().pending_count(), 0);
}

/// Harness: after any successful unmap or protect exactly one pending
/// event exists for the affected address; a failed unmap enqueues
/// nothing; drains are FIFO and bump the generation once.
///
/// Property (crate invariant 4, design.md 4.5 no stale mapping after
/// required invalidation): no completed mutation of an existing mapping
/// without its queued event, and no event without a mutation.
///
/// Model bound: four-table arena; one mapped page plus a symbolic absent
/// page; symbolic replacement flags.
// CEP:ID: MEM-b05
// CEP:WHAT: Kani harness proving the exactly-one-event TLB invariant across unmap, protect, and failed operations, with FIFO drains and exact generation bumps.
// CEP:WHY: The queued event is the model of the required invalidation (design.md 4.2, 4.5); the invariant makes a stale mapping without a queued invalidation impossible within the bound.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_unmap_queues_exactly_one_invalidation; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_unmap_queues_exactly_one_invalidation() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let va: u64 = kani::any();
    kani::assume(is_canonical(va));
    kani::assume((va & OFFSET_MASK) == 0);
    let pa: u64 = kani::any();
    kani::assume((pa & !ADDRESS_MASK) == 0);
    kani::assume(pa >= space.arena().pool_limit());
    let flags = symbolic_flags();
    space.map_4k(va, pa, flags).unwrap();
    assert_eq!(space.tlb().pending_count(), 0, "a fresh map queues nothing");

    space.unmap_4k(va).unwrap();
    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    assert_eq!(events[FIRST_EVENT].va, va);
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);

    let absent: u64 = kani::any();
    kani::assume(is_canonical(absent));
    kani::assume((absent & OFFSET_MASK) == 0);
    kani::assume((absent >> PT_SHIFT) != (va >> PT_SHIFT));
    assert!(matches!(space.unmap_4k(absent), Err(VmmError::NotMapped)));
    assert_eq!(
        space.tlb().pending_count(),
        0,
        "a failed unmap must queue nothing"
    );

    space.map_4k(va, pa, flags).unwrap();
    let replacement = symbolic_flags();
    let old_flags = space.protect(va, replacement).unwrap();
    assert_eq!(old_flags, flags, "protect must return the old flags");
    assert_eq!(space.query(va), Some((pa, replacement)));
    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    let mut drained = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut drained).unwrap(), SINGLE_EVENT);
    assert_eq!(drained[FIRST_EVENT].va, va);
    assert_eq!(drained[FIRST_EVENT].kind, TlbEventKind::Protect);
    assert_eq!(space.tlb().generation(), TWO_DRAINS);
}

/// Harness: across a bounded two-page sequence (map, map, unmap, unmap)
/// over two pages sharing one page table, the accounting invariant
/// (allocated plus free equals total) holds after every operation, the
/// unmaps return the exact mappings, the accounting returns to baseline,
/// and the FIFO drain carries both events in order.
///
/// Property (crate invariant 3, exact accounting): the arena counter and
/// the walked free list agree after every operation, and empty-intermediate
/// release returns the hierarchy to its pre-mapping state.
///
/// Model bound: four-table arena; two symbolic 4 KiB pages constrained to
/// share one PT (bits 21 and up equal) and differ in page number.
// CEP:ID: MEM-b06
// CEP:WHAT: Kani harness proving the arena accounting invariant across a bounded map/map/unmap/unmap sequence with shared intermediates and FIFO draining of both events.
// CEP:WHY: design.md 4.5 resource accounting; the shared-PT constraint exercises the one-leaf-left branch of empty-intermediate release, the branch the single-page harness cannot reach.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_arena_accounting_invariant; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_arena_accounting_invariant() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let baseline = space.arena().allocated_count();
    let va_a: u64 = kani::any();
    kani::assume(is_canonical(va_a));
    kani::assume((va_a & OFFSET_MASK) == 0);
    let va_b: u64 = kani::any();
    kani::assume(is_canonical(va_b));
    kani::assume((va_b & OFFSET_MASK) == 0);
    kani::assume((va_a >> PD_SHIFT) == (va_b >> PD_SHIFT));
    kani::assume((va_a >> PT_SHIFT) != (va_b >> PT_SHIFT));
    let pa_a: u64 = kani::any();
    kani::assume((pa_a & !ADDRESS_MASK) == 0);
    kani::assume(pa_a >= space.arena().pool_limit());
    let pa_b: u64 = kani::any();
    kani::assume((pa_b & !ADDRESS_MASK) == 0);
    kani::assume(pa_b >= space.arena().pool_limit());
    let flags_a = symbolic_flags();
    let flags_b = symbolic_flags();

    space.map_4k(va_a, pa_a, flags_a).unwrap();
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    space.map_4k(va_b, pa_b, flags_b).unwrap();
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    let first = space.unmap_4k(va_a).unwrap();
    assert_eq!(first, (pa_a, flags_a));
    assert_eq!(
        space.arena().allocated_count() + space.arena().free_popcount(),
        PROOF_TABLES as u64
    );
    let second = space.unmap_4k(va_b).unwrap();
    assert_eq!(second, (pa_b, flags_b));
    assert_eq!(
        space.arena().allocated_count(),
        baseline,
        "the sequence must return the accounting to baseline"
    );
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
    assert_eq!(events[FIRST_EVENT].va, va_a, "drain must be FIFO");
    assert_eq!(events[SECOND_EVENT].va, va_b, "drain must be FIFO");
    assert_eq!(events[FIRST_EVENT].kind, TlbEventKind::Unmapped);
    assert_eq!(events[SECOND_EVENT].kind, TlbEventKind::Unmapped);
}
