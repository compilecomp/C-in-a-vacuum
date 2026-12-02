// CEP:FILE: source/kernel/civ-block/src/proofs_merge.rs
// CEP:WHAT: The merge adjacency exactness harness for the block queue: with one symbolic pending request and one symbolic candidate, the queue's merge decision equals exactly the independent adjacency predicate over opcode, buffer class, count capacity, and logical-block adjacency, the applied merged geometry, deadline, and buffer are exact, and a full-capacity adjacent pair does not merge.
// CEP:WHY: design.md 6.1 (I/O scheduler, request merger) makes exact adjacency coalescing a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped scheduler over bounded symbolic requests (threat model TM-2), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: one symbolic pending and one symbolic candidate over the masked windows (address below eight, count one-to-four, full symbolic buffer identifier, deadline below sixteen), plus the concrete full-capacity adjacency probe at the u16 count boundary.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_merge_adjacent_exact; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the threat-model attackers with kani::any over the declared bounds where the threat model (security/threat_model.md) declares untrusted input (TM-2 caller arguments).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-block --harness proof_merge_adjacent_exact
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: one pending entry and one candidate over the masked windows, with the merge adjacency conditions recomputed independently in the harness. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/block_tests.rs (which drives the lowest-position determinism and the gap, foreign-opcode, and foreign-class arms) and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! The merge adjacency exactness harness (see `proofs.rs` for the
//! shared snapshot and symbolic request generator).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::completion::Completion;
use crate::merge::{MergeDecision, MERGE_COUNT_MAX};
use crate::proofs::{
    symbolic_request, PROOF_BLOCK_SIZE, PROOF_BUFFER_A, PROOF_BUFFER_SAME, PROOF_COMPLETIONS,
    PROOF_COUNT_FULL, PROOF_COUNT_ONE_MORE, PROOF_DEADLINE_FAR, PROOF_SLOTS, PROOF_SUBMIT,
};
use crate::queue::{BlockQueue, RequestSlot, SubmitSlot};
use crate::request::{buffer_class, BlockRequest, Opcode};
use crate::SubmitOutcome;

/// Harness: merge adjacency exactness. With one symbolic pending
/// request and one symbolic candidate (both valid data requests over
/// the masked windows), the queue's merge decision equals exactly the
/// independent adjacency predicate: merge front iff the candidate's
/// range immediately precedes the pending range with the same opcode,
/// the same buffer class, and a summing count inside the u16 domain;
/// merge back iff the converse adjacency holds; no merge otherwise.
/// The applied merged geometry, deadline, and buffer are exact, and a
/// full-capacity adjacent pair does not merge.
// CEP:ID: CS-e18
// CEP:WHAT: Proves the merge decision is exactly the adjacency, opcode, class, and capacity conjunction with exact merged geometry and in-place application.
// CEP:WHY: Discharges the request-merger contract (design.md 6.1 I/O scheduler, request merger): coalescing is exactly the adjacency relation (never containment or overflow), deterministic at the lowest position, geometry-preserving, and reorder-free.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: one symbolic pending and one symbolic candidate over the masked windows (address below eight, count one-to-four, full symbolic buffer identifier, deadline below sixteen), plus the concrete full-capacity adjacency probe at the u16 count boundary.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_merge_adjacent_exact; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_merge_adjacent_exact() {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut queue =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();

    let pending = symbolic_request();
    let candidate = symbolic_request();
    queue.enqueue(&pending).unwrap();
    let decision = queue.merge_decision(&candidate);

    let same_op = pending.opcode() == candidate.opcode();
    let same_class = buffer_class(pending.buffer_id()) == buffer_class(candidate.buffer_id());
    let sum_fits =
        u32::from(pending.count()) + u32::from(candidate.count()) <= u32::from(MERGE_COUNT_MAX);
    let front = pending.lba() == candidate.lba() + u64::from(candidate.count());
    let back = candidate.lba() == pending.lba() + u64::from(pending.count());
    let merged_count = pending.count() + candidate.count();

    if !same_op || !same_class || !sum_fits || (!front && !back) {
        assert_eq!(
            decision,
            MergeDecision::NoMerge,
            "a non-adjacent pair merged"
        );
        let outcome = queue.submit(&candidate).unwrap();
        assert_eq!(outcome, SubmitOutcome::Queued);
        assert_eq!(queue.pending_len(), 2);
    } else if front {
        assert_eq!(
            decision,
            MergeDecision::MergeFront {
                position: 0,
                lba: candidate.lba(),
                count: merged_count,
            },
            "the front merge geometry is inexact"
        );
        let outcome = queue.submit(&candidate).unwrap();
        assert_eq!(
            outcome,
            SubmitOutcome::Merged {
                position: 0,
                lba: candidate.lba(),
                count: merged_count,
            }
        );
        assert_eq!(queue.pending_len(), 1, "a merge reordered the ring");
        let grown = queue.pending_at(0).unwrap();
        assert_eq!(grown.lba(), candidate.lba());
        assert_eq!(grown.count(), merged_count);
        assert_eq!(grown.buffer_id(), pending.buffer_id());
        assert_eq!(
            grown.deadline(),
            core::cmp::min(pending.deadline(), candidate.deadline())
        );
    } else {
        assert_eq!(
            decision,
            MergeDecision::MergeBack {
                position: 0,
                lba: pending.lba(),
                count: merged_count,
            },
            "the back merge geometry is inexact"
        );
        let outcome = queue.submit(&candidate).unwrap();
        assert_eq!(
            outcome,
            SubmitOutcome::Merged {
                position: 0,
                lba: pending.lba(),
                count: merged_count,
            }
        );
        assert_eq!(queue.pending_len(), 1, "a merge reordered the ring");
        let grown = queue.pending_at(0).unwrap();
        assert_eq!(grown.lba(), pending.lba());
        assert_eq!(grown.count(), merged_count);
        assert_eq!(grown.buffer_id(), pending.buffer_id());
        assert_eq!(
            grown.deadline(),
            core::cmp::min(pending.deadline(), candidate.deadline())
        );
    }

    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut capacity =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();
    let full = BlockRequest::new(
        Opcode::Write,
        0,
        PROOF_COUNT_FULL,
        PROOF_BUFFER_A,
        PROOF_DEADLINE_FAR,
    );
    let adjacent = BlockRequest::new(
        Opcode::Write,
        u64::from(PROOF_COUNT_FULL),
        PROOF_COUNT_ONE_MORE,
        PROOF_BUFFER_SAME,
        PROOF_DEADLINE_FAR,
    );
    capacity.enqueue(&full).unwrap();
    assert_eq!(
        capacity.merge_decision(&adjacent),
        MergeDecision::NoMerge,
        "an adjacent pair over the count domain merged"
    );
    let outcome = capacity.submit(&adjacent).unwrap();
    assert_eq!(outcome, SubmitOutcome::Queued);
    assert_eq!(capacity.pending_len(), 2);
}
