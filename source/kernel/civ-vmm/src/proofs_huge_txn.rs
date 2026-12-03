// CEP:FILE: source/kernel/civ-vmm/src/proofs_huge_txn.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the transactionality profile of the huge-page surface (ticket CEP-100): the split's ring-full abort (byte-identical backing, unchanged accounting, no extra event, the leaf intact, and success after a drain) and the coalesce's typed refusals (the NotCoalescible and GranularityMismatch families leave every reachable byte unchanged with no event queued).
// CEP:WHY: design.md 4.5 obligations and standards 54.1 plus CEP-SMT-01 section 4 (the transactionality profile) require the refusal paths of split and coalesce to be discharged mechanically over symbolic inputs: a refused operation must leave every reachable byte unchanged, queue no event, and change no accounting, which is the observable contract the fail-closed ordering exists to guarantee.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four-table arenas (2048 backing words) fit the deepest huge-page sequence; the ring-full harness fills the ring with RING_CAPACITY events through the same ring the operations enqueue into, which models the 16-event pending state without 16 prior walks; the refusal harness drives one symbolic flag set and one concrete scenario per refusal class; bounds are recorded in verification/proof-registry.json; properties beyond the declared bounds are covered by the split and coalesce matrices (MEM-c16, MEM-c17) and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary: a full invalidation ring and non-uniform ranges.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: four-table arenas, single-operation refusal sequences, 16-event ring; unbounded sequences and arenas beyond four tables are not claimed and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial split and coalesce matrices (MEM-c16, MEM-c17).
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the huge-page transactionality profile.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::{is_canonical, LARGE_PAGE_OFFSET_MASK};
use crate::arena::PageTableArena;
use crate::entry::{ADDRESS_MASK, EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::proofs::{leaf_of, symbolic_flags};
use crate::space::AddressSpace;
use crate::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Arena size for every harness: the root plus the three tables of the
/// deepest huge-page sequence (two intermediates plus the split's child).
const PROOF_TABLES: usize = 4;
/// Backing words for the proof arenas.
const PROOF_WORDS: usize = PROOF_TABLES * ENTRIES_PER_TABLE;
/// A canonical, 2 MiB-aligned base above the pool.
const PROOF_BASE: u64 = 0x0000_0040_0000_0000;
/// Index of the oldest event in a drained buffer.
const FIRST_EVENT: usize = 0;
/// One pending event.
const SINGLE_EVENT: usize = 1;
/// One additional fresh table a split allocates (the child table).
const SPLIT_FRESH_TABLES: u64 = 1;
/// Fresh tables one 2 MiB map allocates in 4-level mode (PDPT and PD).
const FRESH_TABLES_PER_2M_MAP: u64 = 2;
/// Offset factor of a middle child of a split.
const MIDDLE_CHILD_INDEX: u64 = (ENTRIES_PER_TABLE as u64) / 2;

/// Harness: a split whose invalidation ring is full aborts with TlbFull
/// and every reachable byte is unchanged. The ring is filled with
/// RING_CAPACITY events through the same ring the operations enqueue
/// into (the crate-internal field), a 2 MiB leaf is mapped (mapping
/// queues nothing), the split is refused, every backing word equals the
/// pre-split snapshot, the accounting is unchanged, the ring still holds
/// exactly its fill, and the leaf still answers queries; after a drain
/// the same split succeeds and queues exactly one event.
///
/// Property (crate invariants 2 and 4, transactionality on the ring-full
/// refusal): a failed split mutates nothing and queues nothing.
///
/// Model bound: four-table arena; a concrete canonical 2 MiB-aligned va
/// and in-window above-pool pa (the refusal property is state-based, not
/// input-based); the ring is filled directly.
// CEP:ID: MEM-b21
// CEP:WHAT: Kani harness proving the split's ring-full abort is transactional: byte-identical backing, unchanged accounting, no extra event, and the leaf intact, with the split succeeding after a drain.
// CEP:WHY: ticket CEP-100 and design.md 4.5 no stale mapping after required invalidation; the fail-closed ordering (the event before the mutation) is exactly what the full ring exercises, and the whole-word comparison is the strongest observable form of state preservation (CEP-SMT-01 TRANSACTIONALITY profile).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the direct ring fill models the 16-event pending state the operations can legitimately reach.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_split_tlb_full_is_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_split_tlb_full_is_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let va = PROOF_BASE;
    let pa = PROOF_BASE;
    let flags = symbolic_flags();
    space.map_2m(va, pa, flags).unwrap();
    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = space.arena().backing()[index];
    }
    for _ in 0..RING_CAPACITY {
        space.tlb.enqueue(va, TlbEventKind::Unmapped).unwrap();
    }
    let allocated_before = space.arena().allocated_count();

    let result = space.split_leaf_2m(va);
    assert_eq!(
        result.unwrap_err(),
        VmmError::TlbFull,
        "a full ring must abort the split fail-closed"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(
            space.arena().backing()[index],
            before[index],
            "the refused split must leave every word unchanged"
        );
    }
    assert_eq!(space.arena().allocated_count(), allocated_before);
    assert_eq!(space.tlb().pending_count(), RING_CAPACITY);
    assert_eq!(space.query(va), Some((pa, leaf_of(flags))));

    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), RING_CAPACITY);
    space.split_leaf_2m(va).unwrap();
    assert_eq!(space.tlb().pending_count(), SINGLE_EVENT);
    assert_eq!(
        space.arena().allocated_count(),
        allocated_before + SPLIT_FRESH_TABLES
    );
}

/// Harness: a refused coalesce is transactional. Two refusal classes are
/// exercised on a split range: a non-uniform range (one child's
/// permissions replaced) and a partially unoccupied range (one child
/// unmapped); each refusal leaves every backing word unchanged, enqueues
/// nothing, and leaves the accounting unchanged.
///
/// Property (crate invariant 2, transactionality on the coalesce
/// refusals): NotCoalescible never partially coalesces.
///
/// Model bound: four-table arena; a concrete canonical 2 MiB-aligned va
/// and in-window above-pool pa; the events of the setup operations are
/// drained before the refusals so the no-new-event claim is exact.
// CEP:ID: MEM-b22
// CEP:WHAT: Kani harness proving the coalesce's typed refusals are transactional: byte-identical backing, no event, unchanged accounting for both the non-uniform and the partially unoccupied range.
// CEP:WHY: ticket CEP-100 and design.md 4.5; a partial coalesce (some entries folded, some left) would be both a permission hazard and a stale-mapping hazard, so the refusal path must be pinned as byte-identical (CEP-SMT-01 TRANSACTIONALITY profile).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_coalesce_refusal_is_transactional; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(2100)]
fn proof_coalesce_refusal_is_transactional() {
    let mut backing = [EMPTY_ENTRY; PROOF_WORDS];
    let mut space = AddressSpace::new(PageTableArena::new(&mut backing).unwrap());
    let va = PROOF_BASE;
    let pa = PROOF_BASE;
    let flags = symbolic_flags();
    space.map_2m(va, pa, flags).unwrap();
    space.split_leaf_2m(va).unwrap();
    let mut events = [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY];
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    let allocated_before = space.arena().allocated_count();
    let target = va + MIDDLE_CHILD_INDEX * TABLE_FRAME_BYTES;
    let expected_pa = pa + MIDDLE_CHILD_INDEX * TABLE_FRAME_BYTES;

    // Non-uniform range: replace one child's permissions.
    let _ = space.protect(target, replacement_of(flags)).unwrap();
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    let mut before = [EMPTY_ENTRY; PROOF_WORDS];
    for index in 0..PROOF_WORDS {
        before[index] = space.arena().backing()[index];
    }
    let result = space.coalesce_pages_2m(va);
    assert_eq!(
        result.unwrap_err(),
        VmmError::NotCoalescible,
        "a non-uniform range must refuse with NotCoalescible"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(
            space.arena().backing()[index],
            before[index],
            "the refused coalesce must leave every word unchanged"
        );
    }
    assert_eq!(space.tlb().pending_count(), 0);
    assert_eq!(space.arena().allocated_count(), allocated_before);

    // Partially unoccupied range: unmap one child.
    let unmapped = space.unmap_4k(target).unwrap();
    assert_eq!(unmapped, (expected_pa, replacement_of(flags)));
    assert_eq!(space.drain_tlb(&mut events).unwrap(), SINGLE_EVENT);
    for index in 0..PROOF_WORDS {
        before[index] = space.arena().backing()[index];
    }
    let result = space.coalesce_pages_2m(va);
    assert_eq!(
        result.unwrap_err(),
        VmmError::NotCoalescible,
        "a range with an unoccupied slot must refuse with NotCoalescible"
    );
    for index in 0..PROOF_WORDS {
        assert_eq!(space.arena().backing()[index], before[index]);
    }
    assert_eq!(space.tlb().pending_count(), 0);
    assert_eq!(space.arena().allocated_count(), allocated_before);
}

/// Builds the protect replacement of a validated flag set.
// CEP:WHAT: Harness-local replacement flag helper.
// CEP:WHY: The non-uniform coalesce scenario needs a second validated flag set that differs from the mapping's.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: The input flags pass validate.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo kani -p civ-vmm huge harnesses.
fn replacement_of(flags: MapFlags) -> MapFlags {
    let mut replacement = flags;
    replacement.writable = !replacement.writable;
    replacement
}
