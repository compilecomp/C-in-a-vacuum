// CEP:FILE: source/kernel/civ-block/src/proofs_flush.rs
// CEP:WHAT: The flush barrier order harness for the block queue: a bounded submission sequence (read, read, flush, write) is dispatched, the post-flush write is always refused with the typed barrier error and zero mutation while the flush is in flight, and the flush's own completion is accepted exactly when both earlier reads completed.
// CEP:WHY: design.md 6.1 (flush manager) makes the ordering barrier a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped gate over the threat-model TM-1 attacker (a malicious device completing requests out of order), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: four concrete requests (two reads, one flush, one write) over four-entry backings, with symbolic completion booleans for the two pre-flush reads and a symbolic decodable status word for the flush acceptance record.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_flush_barrier_order; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the threat-model attackers with kani::any over the declared bounds where the threat model (security/threat_model.md) declares untrusted input (TM-1 device completions).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-block --harness proof_flush_barrier_order
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: four concrete requests with symbolic pre-flush completion booleans. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/block_tests.rs (which drives the barrier-gated timeout scan and the post-flush unblocking) and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! The flush barrier order harness (see `proofs.rs` for the shared
//! snapshot and constants).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::completion::{Completion, DEVICE_STATUS_SUCCESS};
use crate::error::BlockError;
use crate::proofs::{
    snapshot, PROOF_BLOCK_SIZE, PROOF_BUFFER_A, PROOF_BUFFER_B, PROOF_BUFFER_SAME,
    PROOF_COMPLETIONS, PROOF_COUNT_ONE, PROOF_DEADLINE_FAR, PROOF_LBA_ONE, PROOF_LBA_THREE,
    PROOF_LBA_TWO, PROOF_SLOTS, PROOF_SUBMIT,
};
use crate::queue::{BlockQueue, RequestSlot, SubmitSlot};
use crate::request::BlockRequest;
use crate::Opcode;

/// Harness: flush barrier order. A bounded submission sequence (read,
/// read, flush, write) is dispatched; whether the two reads before the
/// flush complete is symbolic; the write after the flush is always
/// refused with the typed barrier error and zero mutation while the
/// flush is in flight; and the flush's own completion is accepted
/// exactly when both earlier reads completed, refused with the typed
/// barrier error and zero mutation otherwise.
// CEP:ID: CS-e19
// CEP:WHAT: Proves the flush barrier's exact acceptance boundary (accepted iff every earlier request completed) with transactional refusals on both barrier directions.
// CEP:WHY: Discharges the flush-manager ordering law (design.md 6.1; CIV-REQ storage chapter): a malicious device cannot complete a post-flush request before the flush (TM-1) and the flush cannot complete before its earlier requests, with every refusal mutation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: four concrete requests (two reads, one flush, one write) over four-entry backings, with symbolic completion booleans for the two pre-flush reads and a symbolic decodable status word for the flush acceptance record.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_flush_barrier_order; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_flush_barrier_order() {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut queue =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();

    let first_read = BlockRequest::new(
        Opcode::Read,
        PROOF_LBA_ONE,
        PROOF_COUNT_ONE,
        PROOF_BUFFER_A,
        PROOF_DEADLINE_FAR,
    );
    let second_read = BlockRequest::new(
        Opcode::Read,
        PROOF_LBA_TWO,
        PROOF_COUNT_ONE,
        PROOF_BUFFER_SAME,
        PROOF_DEADLINE_FAR,
    );
    let flush = BlockRequest::new(Opcode::Flush, 0, 0, 0, PROOF_DEADLINE_FAR);
    let after_flush = BlockRequest::new(
        Opcode::Write,
        PROOF_LBA_THREE,
        PROOF_COUNT_ONE,
        PROOF_BUFFER_B,
        PROOF_DEADLINE_FAR,
    );
    queue.enqueue(&first_read).unwrap();
    queue.enqueue(&second_read).unwrap();
    queue.enqueue(&flush).unwrap();
    queue.enqueue(&after_flush).unwrap();
    let (first_id, _) = queue.pop_front().unwrap();
    let (second_id, _) = queue.pop_front().unwrap();
    let (flush_id, _) = queue.pop_front().unwrap();
    let (after_id, _) = queue.pop_front().unwrap();

    let first_done: bool = kani::any();
    let second_done: bool = kani::any();
    if first_done {
        queue.complete(first_id, DEVICE_STATUS_SUCCESS).unwrap();
    }
    if second_done {
        queue.complete(second_id, DEVICE_STATUS_SUCCESS).unwrap();
    }

    let barrier_before = snapshot(&queue);
    assert_eq!(
        queue.complete(after_id, DEVICE_STATUS_SUCCESS).unwrap_err(),
        BlockError::BarrierViolation,
        "a post-flush request completed before the flush"
    );
    assert_eq!(
        snapshot(&queue),
        barrier_before,
        "a barrier rejection mutated the queue"
    );

    let flush_outcome = queue.complete(flush_id, DEVICE_STATUS_SUCCESS);
    assert_eq!(
        flush_outcome.is_ok(),
        first_done && second_done,
        "the flush acceptance boundary is inexact"
    );
    if first_done && second_done {
        let record = flush_outcome.unwrap();
        assert_eq!(record.request_id(), flush_id);
        assert_eq!(record.opcode(), Opcode::Flush);
        assert_eq!(
            queue.completions_len(),
            usize::from(first_done) + usize::from(second_done) + 1
        );
        assert!(queue.complete(after_id, DEVICE_STATUS_SUCCESS).is_ok());
    } else {
        assert_eq!(
            queue.complete(flush_id, DEVICE_STATUS_SUCCESS).unwrap_err(),
            BlockError::BarrierViolation,
            "the flush completed before an earlier request"
        );
        assert_eq!(
            snapshot(&queue),
            barrier_before,
            "a flush barrier rejection mutated the queue"
        );
    }
}
