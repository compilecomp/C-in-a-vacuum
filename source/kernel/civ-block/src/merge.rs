// CEP:FILE: source/kernel/civ-block/src/merge.rs
// CEP:WHAT: The elevator merge policy: the pair-level adjacency decision between a candidate request and one pending request (exact logical-block adjacency, same opcode, same buffer class, merged count fitting the u16 domain) and the queue-level MergeDecision carrying the chosen partner position and the exact merged geometry.
// CEP:WHY: design.md 6.1 (I/O scheduler, request merger): coalescing physically adjacent transfers before dispatch reduces command count without reordering the queue; the conditions are stated exactly and checked with checked arithmetic so an adversarial caller cannot craft an overflow into a bogus merge (threat model TM-2).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The decision functions are total and pure; a non-mergeable pair yields NoPair/NoMerge with no state touched. Merging is applied by the queue, which rewrites the partner in place.
// CEP:ASSUMES: The candidate and pending requests are validated block requests; the pending view is the submission ring in FIFO order; flush requests never merge (they carry no geometry).
// CEP:COST: O(1) for the pair decision; the queue-level scan is O(pending) with early exit at the first mergeable partner.
// CEP:EVIDENCE: merge-condition and geometry tests in source/kernel/civ-block/tests/block_tests.rs; Kani harness proof_merge_adjacent_exact in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Threat model TM-2: the candidate's fields are untrusted caller input; adjacency uses checked addition so overflow never fabricates an adjacency.

//! The elevator merge policy.

use crate::request::{buffer_class, BlockRequest};

/// The merged block count must fit the u16 count field.
// CEP:WHAT: The merged-count capacity bound.
// CEP:WHY: The merged request's count field is u16; the bound keeps the coalescing rule exact (sum at or below the field domain top, checked in u32 arithmetic with no wrap).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition (a pair whose summed count exceeds it does not merge).
// CEP:ASSUMES: The u16 count domain is the request's declared geometry domain.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capacity-boundary tests in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
pub const MERGE_COUNT_MAX: u16 = u16::MAX;

/// The pair-level merge outcome between a candidate and one pending
/// request.
///
/// `Front` means the candidate's block range immediately precedes the
/// pending request's range (`candidate.lba + candidate.count ==
/// pending.lba`); `Back` means the pending range immediately precedes
/// the candidate's (`pending.lba + pending.count == candidate.lba`).
// CEP:WHAT: The pair-level merge decision type.
// CEP:WHY: The queue-level scan composes per-pair outcomes; a dedicated small enum keeps the pair contract separate from queue positions (design.md 6.1 request merger).
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: The variant semantics are the exact adjacency relations above.
// CEP:COST: O(1) compare.
// CEP:EVIDENCE: pair-level assertions via the queue in tests/block_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PairDecision {
    /// The pair does not merge.
    NoPair,
    /// The candidate precedes the pending request adjacently.
    Front,
    /// The pending request precedes the candidate adjacently.
    Back,
}

/// The queue-level merge decision for a candidate request.
///
/// `MergeFront`/`MergeBack` carry the chosen partner's pending position
/// (zero is the front of the submission ring, the next request to pop)
/// and the exact merged geometry: the merged logical block address and
/// the merged block count. The queue applies the decision by rewriting
/// the partner in place; no queue position changes.
// CEP:WHAT: The queue-level merge decision type with partner position and merged geometry.
// CEP:WHY: design.md 6.1 request merger; the caller needs the exact merged geometry to account buffers, and the position to name which pending request grew.
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: The position indexes the pending view (the submission ring in FIFO order), not the backing array.
// CEP:COST: O(1) value.
// CEP:EVIDENCE: geometry assertions in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MergeDecision {
    /// The candidate does not merge with any pending request.
    NoMerge,
    /// The candidate merges in front of the pending request at `position`.
    MergeFront {
        /// The partner's position in the pending (FIFO) view.
        position: usize,
        /// The merged transfer's logical block address.
        lba: u64,
        /// The merged transfer's block count.
        count: u16,
    },
    /// The candidate merges at the back of the pending request at `position`.
    MergeBack {
        /// The partner's position in the pending (FIFO) view.
        position: usize,
        /// The merged transfer's logical block address.
        lba: u64,
        /// The merged transfer's block count.
        count: u16,
    },
}

/// Decides whether one candidate merges with one pending request.
///
/// The exact conditions (all must hold):
///
/// - the opcodes are equal and are not `Flush` (a flush carries no
///   geometry and never merges);
/// - the buffer classes are equal
///   (`buffer_class` of both
///   identifiers);
/// - exactly one adjacency holds, checked with checked addition so an
///   overflowing `lba + count` never equals a pending address:
///   `Front`: `candidate.lba + candidate.count == pending.lba`;
///   `Back`: `pending.lba + pending.count == candidate.lba`;
/// - the merged count `pending.count + candidate.count` is at or below
///   `MERGE_COUNT_MAX` (compared in u32 arithmetic with no wrap).
///
/// Otherwise the pair does not merge.
// CEP:ID: CS-d122
// CEP:WHAT: Decides the pair-level merge with exact adjacency, opcode, class, and capacity conditions, checked in overflow-free arithmetic.
// CEP:WHY: design.md 6.1 request merger: coalescing must be exactly the adjacency relation (never a containment or overlap), restricted to same-opcode same-class transfers, and bounded by the count field domain; TM-2 makes the candidate's fields untrusted, so adjacency uses checked adds (an overflow cannot fabricate equality).
// CEP:STATUS: complete
// CEP:FAILURE: Returns NoPair for every non-mergeable pair; the function is pure and total (no panics, no state).
// CEP:ASSUMES: Both requests are geometrically validated (the queue validates before consulting the merge policy).
// CEP:COST: O(1); one opcode compare, one class compare, two checked adds, one u32 sum and compare.
// CEP:EVIDENCE: test_merge_adjacency_exact_conditions in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact (symbolic lba/count pairs in small bounds).
// CEP:SECURITY: Threat model TM-2: untrusted fields; overflow-safe comparisons only.
pub(crate) fn pair_decision(candidate: &BlockRequest, pending: &BlockRequest) -> PairDecision {
    if candidate.opcode() != pending.opcode() {
        return PairDecision::NoPair;
    }
    if candidate.is_flush() {
        return PairDecision::NoPair;
    }
    if buffer_class(candidate.buffer_id()) != buffer_class(pending.buffer_id()) {
        return PairDecision::NoPair;
    }
    let merged = u32::from(pending.count()) + u32::from(candidate.count());
    if merged > u32::from(MERGE_COUNT_MAX) {
        return PairDecision::NoPair;
    }
    let candidate_end = candidate.lba().checked_add(u64::from(candidate.count()));
    let pending_end = pending.lba().checked_add(u64::from(pending.count()));
    if candidate_end == Some(pending.lba()) {
        return PairDecision::Front;
    }
    if pending_end == Some(candidate.lba()) {
        return PairDecision::Back;
    }
    PairDecision::NoPair
}

/// Computes the exact merged geometry of one mergeable pair.
///
/// `Front` yields `(candidate.lba, pending.count + candidate.count)`
/// (the candidate's range precedes and extends the pending range);
/// `Back` yields `(pending.lba, pending.count + candidate.count)`.
/// The sum is the same pair sum the pair decision already bounded, so
/// the u16 cast is exact by precondition.
// CEP:WHAT: Computes the merged (lba, count) geometry of one mergeable pair.
// CEP:WHY: The merged geometry is the exactness contract of the merger (the merged transfer covers exactly the union of the two adjacent ranges, nothing more); centralizing it keeps the queue's apply path and the decision's reported geometry single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for the decision values the pair decision can return (the u16 sum is exact by the checked precondition).
// CEP:ASSUMES: The decision is the pair decision of this candidate/pending pair (the sum is at or below MERGE_COUNT_MAX).
// CEP:COST: O(1); one add, one cast, one match.
// CEP:EVIDENCE: geometry assertions in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
pub(crate) const fn merged_geometry(
    candidate: &BlockRequest,
    pending: &BlockRequest,
    decision: PairDecision,
) -> (u64, u16) {
    let sum = (pending.count() as u32) + (candidate.count() as u32);
    match decision {
        PairDecision::Front => (candidate.lba(), sum as u16),
        PairDecision::Back => (pending.lba(), sum as u16),
        PairDecision::NoPair => (pending.lba(), pending.count()),
    }
}
