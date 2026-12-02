// CEP:FILE: source/kernel/civ-block/src/proofs_timeout.rs
// CEP:WHAT: The timeout fire exactness harness for the block queue: with one symbolic deadline inside a sixteen-tick window and one symbolic clock reading inside the same window plus one, the per-request timeout fires exactly when the deadline is strictly before the reading, and neither the scan, a device completion, nor a second timeout request can fire the request again afterwards.
// CEP:WHY: design.md 6.1 (device timeout manager) makes deadline exactness and the never-twice identifier lifecycle mechanical obligations (standards 54.1 FV prime law), discharged against the shipped timeout paths over bounded symbolic clocks (threat model TM-2 caller-supplied readings), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: one symbolic deadline in zero-to-fifteen, one symbolic clock reading in zero-to-sixteen, one in-flight request over four-entry backings, and one follow-up scan tick one past the reading.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_timeout_fire_exactness; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the threat-model attackers with kani::any over the declared bounds where the threat model (security/threat_model.md) declares untrusted input (TM-2 caller arguments, TM-1 replayed completions).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-block --harness proof_timeout_fire_exactness
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: one in-flight request, one symbolic deadline and clock reading inside the sixteen-tick window. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/block_tests.rs (which drives the boundary tick, the barrier-gated batch scan, and the post-timeout lifecycle) and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! The timeout fire exactness harness (see `proofs.rs` for the shared
//! snapshot and constants).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::completion::{Completion, IoStatus, DEVICE_STATUS_SUCCESS};
use crate::error::BlockError;
use crate::proofs::{
    snapshot, PROOF_BLOCK_SIZE, PROOF_BUFFER_A, PROOF_COMPLETIONS, PROOF_COUNT_ONE,
    PROOF_DEADLINE_BOUND, PROOF_LBA_ONE, PROOF_SLOTS, PROOF_SUBMIT,
};
use crate::queue::{BlockQueue, RequestSlot, SubmitSlot};
use crate::request::BlockRequest;
use crate::Opcode;

/// Harness: timeout fire exactness. With one symbolic deadline inside
/// a sixteen-tick window and one symbolic clock reading inside the
/// same window plus one, the per-request timeout fires exactly when
/// the deadline is strictly before the reading (the reading equal to
/// the deadline does not fire, the error is the typed
/// DeadlineNotReached with zero mutation); after firing, neither the
/// scan nor a device completion nor a second timeout request can fire
/// the request again (the duplicate and stale rejections hold with
/// zero mutation), and the drained record carries the kernel-minted
/// Timeout status.
// CEP:ID: CS-e20
// CEP:WHAT: Proves the timeout boundary exactness (fires iff deadline < now) and the never-twice fail-closed identifier lifecycle after a timeout.
// CEP:WHY: Discharges the device timeout manager's exactness contract (design.md 6.1; CIV-REQ storage chapter): no early or late firing, no double firing, and a timed-out request's identifier fails closed exactly like a completed one.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: one symbolic deadline in zero-to-fifteen, one symbolic clock reading in zero-to-sixteen, one in-flight request over four-entry backings, and one follow-up scan tick one past the reading.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_timeout_fire_exactness; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_timeout_fire_exactness() {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut queue =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();

    let deadline: u64 = kani::any();
    kani::assume(deadline < PROOF_DEADLINE_BOUND);
    let request = BlockRequest::new(
        Opcode::Read,
        PROOF_LBA_ONE,
        PROOF_COUNT_ONE,
        PROOF_BUFFER_A,
        deadline,
    );
    queue.enqueue(&request).unwrap();
    let (id, _) = queue.pop_front().unwrap();

    let now: u64 = kani::any();
    kani::assume(now <= PROOF_DEADLINE_BOUND);
    let outcome = queue.expire_request(id, now);
    if deadline < now {
        let record = outcome.unwrap();
        assert_eq!(record.status(), IoStatus::Timeout);
        assert_eq!(record.request_id(), id);
        assert_eq!(queue.scan_timeouts(now + 1), 0, "the timeout fired twice");
        assert_eq!(
            queue.complete(id, DEVICE_STATUS_SUCCESS).unwrap_err(),
            BlockError::DuplicateCompletion,
            "a device completion replayed onto a timed-out request"
        );
        assert_eq!(
            queue.expire_request(id, now + 1).unwrap_err(),
            BlockError::DuplicateCompletion,
            "the timeout fired twice by identifier"
        );
        let drained = queue.pop_completion().unwrap();
        assert_eq!(drained.status(), IoStatus::Timeout);
        assert_eq!(
            queue.expire_request(id, now + 1).unwrap_err(),
            BlockError::StaleCompletion,
            "the drained timed-out identifier resolved"
        );
        assert_eq!(
            queue.complete(id, DEVICE_STATUS_SUCCESS).unwrap_err(),
            BlockError::StaleCompletion,
            "the drained timed-out identifier resolved for the device"
        );
    } else {
        let idle_before = snapshot(&queue);
        assert_eq!(
            outcome.unwrap_err(),
            BlockError::DeadlineNotReached,
            "the timeout fired before the deadline"
        );
        assert_eq!(
            queue.scan_timeouts(now),
            0,
            "the scan fired a request at or before its deadline"
        );
        assert_eq!(queue.inflight_count(), 1);
        assert_eq!(snapshot(&queue), idle_before);
    }
}
