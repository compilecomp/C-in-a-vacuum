// CEP:FILE: source/kernel/civ-block/src/proofs_completion.rs
// CEP:WHAT: The fail-closed completion-validation harness for the block queue: over the full symbolic u64 identifier space crossed with the full symbolic u16 status-word space, a completion is accepted exactly when the identifier is the live minted one and the word decodes, every other pair rejects with the exact classified error and byte-identical state, and the duplicate and stale rejections hold before and after the drain.
// CEP:WHY: design.md 5.3 (device input untrusted) and 6.1 (completion queues) make the untrusted completion boundary a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped validator over the threat-model TM-1 attacker (a malicious device injecting arbitrary completions), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: the phase-one queue explores the complete symbolic u64 identifier space and u16 status-word space with one live in-flight request; the phase-two queue explores both decodable status words on the valid identifier; four-entry backings throughout.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_completion_validation_fail_closed; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the threat-model attackers with kani::any over full spaces where the threat model (security/threat_model.md) declares untrusted input (TM-1 device completions).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-block --harness proof_completion_validation_fail_closed
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: one live in-flight request over four-entry backings; the identifier and status word are exhaustive over their full u64 and u16 spaces. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/block_tests.rs and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! The fail-closed completion-validation harness (see `proofs.rs` for
//! the shared snapshot and symbolic request generator).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::completion::{Completion, DEVICE_STATUS_ERROR, DEVICE_STATUS_SUCCESS};
use crate::error::BlockError;
use crate::proofs::{
    snapshot, symbolic_request, PROOF_BLOCK_SIZE, PROOF_COMPLETIONS, PROOF_SLOTS, PROOF_SUBMIT,
};
use crate::queue::{BlockQueue, RequestSlot, SubmitSlot};
use crate::request::{RequestId, REQUEST_ID_DOMAIN_LIMIT, REQUEST_INDEX_MASK};

/// Harness: completion validation fail-closed. Over the full symbolic
/// u64 identifier space crossed with the full symbolic u16 status-word
/// space, a completion is accepted exactly when the identifier is the
/// live minted one and the word decodes; every other pair is rejected
/// with the exact classified error and byte-identical state. A second
/// queue then pins the double-completion rejection before the drain
/// and the stale rejection after it, both with zero mutation.
// CEP:ID: CS-e17
// CEP:WHAT: Proves the fail-closed completion validator over the exhaustive identifier and status-word space with exact classification, exact retirement of the valid request, and transactional duplicate and stale rejections.
// CEP:WHY: Discharges the TM-1 boundary (design.md 5.3, 6.1; threat model TM-1 malicious device): forged, stale, and double completions cannot retire or mutate anything, kernel statuses cannot be claimed, and a valid completion retires exactly the right request.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the phase-one queue explores the complete symbolic u64 identifier space and u16 status-word space with one live in-flight request; the phase-two queue explores both decodable status words on the valid identifier; four-entry backings throughout.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_completion_validation_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_completion_validation_fail_closed() {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut first =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();
    let request = symbolic_request();
    first.enqueue(&request).unwrap();
    let (valid, popped) = first.pop_front().unwrap();
    assert_eq!(popped, request);
    assert_eq!(first.inflight_count(), 1);

    let raw: u64 = kani::any();
    let word: u16 = kani::any();
    let decodes = word == DEVICE_STATUS_SUCCESS || word == DEVICE_STATUS_ERROR;
    let before = snapshot(&first);
    let outcome = first.complete(RequestId::from_raw(raw), word);
    if raw == valid.raw() && decodes {
        let record = outcome.unwrap();
        assert_eq!(record.request_id(), valid);
        assert_eq!(record.status().as_word(), word);
        assert_eq!(record.opcode(), request.opcode());
        assert_eq!(record.lba(), request.lba());
        assert_eq!(record.count(), request.count());
        assert_eq!(record.buffer_id(), request.buffer_id());
        assert_eq!(first.completions_len(), 1);
        assert_eq!(first.inflight_count(), 0);
    } else {
        let expected = if !decodes {
            BlockError::InvalidStatus
        } else if raw >= REQUEST_ID_DOMAIN_LIMIT || (raw & REQUEST_INDEX_MASK) >= PROOF_SLOTS as u64
        {
            BlockError::UnknownCompletion
        } else {
            BlockError::StaleCompletion
        };
        assert_eq!(
            outcome.unwrap_err(),
            expected,
            "the rejection class disagreed with the validation order"
        );
        assert_eq!(snapshot(&first), before, "a rejection mutated the queue");
    }

    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut second =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();
    second.enqueue(&request).unwrap();
    let (valid, _) = second.pop_front().unwrap();
    let word_bit: u8 = kani::any();
    let good_word = if word_bit == 0 {
        DEVICE_STATUS_SUCCESS
    } else {
        DEVICE_STATUS_ERROR
    };
    let record = second.complete(valid, good_word).unwrap();
    assert_eq!(record.request_id(), valid);
    assert_eq!(record.status().as_word(), good_word);

    let double_before = snapshot(&second);
    assert_eq!(
        second.complete(valid, DEVICE_STATUS_SUCCESS).unwrap_err(),
        BlockError::DuplicateCompletion,
        "a double completion before the drain must fail closed"
    );
    assert_eq!(
        snapshot(&second),
        double_before,
        "a duplicate rejection mutated the queue"
    );

    let drained = second.pop_completion().unwrap();
    assert_eq!(drained.request_id(), valid);
    let stale_before = snapshot(&second);
    assert_eq!(
        second.complete(valid, DEVICE_STATUS_SUCCESS).unwrap_err(),
        BlockError::StaleCompletion,
        "the drained identifier must fail closed forever"
    );
    assert_eq!(
        snapshot(&second),
        stale_before,
        "a stale rejection mutated the queue"
    );
}
