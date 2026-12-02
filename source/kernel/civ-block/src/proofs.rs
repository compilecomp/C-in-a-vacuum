// CEP:FILE: source/kernel/civ-block/src/proofs.rs
// CEP:WHAT: Shared Kani harness scaffolding for the block queue (the proof backing capacities, the owned state-snapshot type with its copy loops, and the symbolic request generator) plus the FIFO conservation harness; the completion-validation, merge, flush-barrier, and timeout harnesses live in their own proofs_<aspect>.rs modules.
// CEP:WHY: design.md 6.1 submission queues make FIFO conservation and bounded capacity mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source over bounded symbolic requests (threat model TM-2), not against a review comment; the shared snapshot and generator keep every harness's transactionality witness and input construction identical while keeping each FV-1 file inside the 400-line atomic-file bound.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: every harness builds its queue over fixed four-entry backings (submission, request slots, completion records); symbolic request fields are masked to small bounds (logical block addresses below eight, counts in one-to-four, deadlines in a sixteen-tick window); per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-block --harness <name>; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the threat-model attackers with kani::any over full spaces where the threat model (security/threat_model.md) declares untrusted input (TM-1 device completions, TM-2 caller arguments).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-block --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: four-entry rings and slots, symbolic request fields masked to small windows (addresses below eight, counts one-to-four, deadlines in a sixteen-tick window); the completion identifier and status word are exhaustive over their full u64 and u16 spaces in the fail-closed harness. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/block_tests.rs and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! Shared Kani proof scaffolding and the FIFO conservation harness.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in
//! verification/proof-registry.json. The completion-validation, merge,
//! flush-barrier, and timeout harnesses live in
//! `proofs_completion.rs`, `proofs_merge.rs`, `proofs_flush.rs`, and
//! `proofs_timeout.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::completion::Completion;
use crate::error::BlockError;
use crate::queue::{BlockQueue, RequestSlot, SubmitSlot};
use crate::request::{BlockRequest, Opcode, RequestId};

/// Backing capacity of every proof queue's submission ring.
pub(crate) const PROOF_SUBMIT: usize = 4;
/// Backing capacity of every proof queue's request slot array.
pub(crate) const PROOF_SLOTS: usize = 4;
/// Backing capacity of every proof queue's completion ring.
pub(crate) const PROOF_COMPLETIONS: usize = 4;
/// Device block size used by every proof queue.
pub(crate) const PROOF_BLOCK_SIZE: u64 = 512;
/// Logical block address mask of the symbolic request windows.
pub(crate) const PROOF_LBA_BOUND: u64 = 8;
/// Block count window of the symbolic request generators.
pub(crate) const PROOF_COUNT_BOUND: u16 = 4;
/// Deadline window of the symbolic request generators.
pub(crate) const PROOF_DEADLINE_BOUND: u64 = 16;
/// A canonical nonzero buffer identifier for concrete probes.
pub(crate) const PROOF_BUFFER_A: u32 = 0x0100_0000;
/// A second canonical buffer identifier of the same class.
pub(crate) const PROOF_BUFFER_SAME: u32 = 0x0100_0001;
/// A buffer identifier of a different class for separation probes.
pub(crate) const PROOF_BUFFER_B: u32 = 0x0200_0000;
/// A far deadline that no bounded probe reaches.
pub(crate) const PROOF_DEADLINE_FAR: u64 = 64;
/// Canonical logical block addresses for concrete probes.
pub(crate) const PROOF_LBA_ONE: u64 = 1;
/// Canonical logical block address of the second probe request.
pub(crate) const PROOF_LBA_TWO: u64 = 2;
/// Canonical logical block address of the third probe request.
pub(crate) const PROOF_LBA_THREE: u64 = 3;
/// A canonical single-block count.
pub(crate) const PROOF_COUNT_ONE: u16 = 1;
/// The full capacity-bound count of the merge capacity probe.
pub(crate) const PROOF_COUNT_FULL: u16 = crate::merge::MERGE_COUNT_MAX;
/// The single-block count that overflows the merge capacity bound.
pub(crate) const PROOF_COUNT_ONE_MORE: u16 = 1;

/// One owned copy of the complete queue state for transactionality
/// assertions.
// CEP:WHAT: Defines the owned state snapshot type of the proof harnesses.
// CEP:WHY: The transactionality property compares the full state including generations and ring metadata, so the snapshot owns a copy of every component behind one named type (the test-side snapshot pattern of the reference crates).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths.
// CEP:ASSUMES: Proof-time only; the copied arrays match the proof backing capacities by construction.
// CEP:COST: O(PROOF_SUBMIT + PROOF_SLOTS + PROOF_COMPLETIONS) per snapshot.
// CEP:EVIDENCE: the transactionality assertions of every harness in this file and the proofs_<aspect>.rs modules.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ProofSnapshot {
    next_sequence: u64,
    submit_head: usize,
    submit_len: usize,
    submit: [SubmitSlot; PROOF_SUBMIT],
    slots: [RequestSlot; PROOF_SLOTS],
    completion_head: usize,
    completion_len: usize,
    completions: [Completion; PROOF_COMPLETIONS],
}

/// Copies one queue's complete state into an owned snapshot.
// CEP:ID: CS-d133
// CEP:WHAT: Snapshots one block queue's state (sequence counter, ring heads and lengths, submission entries, request slots, completion records) into the owned proof type through explicit copy loops.
// CEP:WHY: The fail-closed harnesses assert zero state mutation by comparing an owned before-snapshot with the state after the rejected operation; the copy loops keep the snapshot free of intrinsics Kani would have to model, and the body exceeds the statement threshold so it carries its own registered identifier.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for a queue built over the proof backing capacities.
// CEP:ASSUMES: The queue's backings hold exactly the proof capacities.
// CEP:COST: O(PROOF_SUBMIT + PROOF_SLOTS + PROOF_COMPLETIONS) per call.
// CEP:EVIDENCE: the transactionality assertions of every harness in this file and the proofs_<aspect>.rs modules.
pub(crate) fn snapshot(queue: &BlockQueue<'_>) -> ProofSnapshot {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut index = 0;
    while index < PROOF_SUBMIT {
        submit[index] = queue.submit[index];
        index += 1;
    }
    index = 0;
    while index < PROOF_SLOTS {
        slots[index] = queue.slots[index];
        index += 1;
    }
    index = 0;
    while index < PROOF_COMPLETIONS {
        completions[index] = queue.completions[index];
        index += 1;
    }
    ProofSnapshot {
        next_sequence: queue.next_sequence,
        submit_head: queue.submit_head,
        submit_len: queue.submit_len,
        submit,
        slots,
        completion_head: queue.completion_head,
        completion_len: queue.completion_len,
        completions,
    }
}

/// Generates one symbolic, geometrically valid data request with
/// bounded fields.
// CEP:WHAT: Generates one symbolic valid read/write request over the masked windows.
// CEP:WHY: The conservation and merge harnesses need requests that always pass validation (the property under test is order and geometry, not rejection), so the generator masks every field into the declared valid window.
// CEP:STATUS: complete
// CEP:FAILURE: none; the generated request always validates against PROOF_BLOCK_SIZE.
// CEP:ASSUMES: The masked windows (address below eight, count one-to-four, deadline below sixteen) keep the geometry inside the u64 domain and the byte length below the overflow bound.
// CEP:COST: O(1); five symbolic values and one modulo window each.
// CEP:EVIDENCE: harnesses proof_enqueue_dequeue_conservation, proof_completion_validation_fail_closed, and proof_merge_adjacent_exact.
pub(crate) fn symbolic_request() -> BlockRequest {
    let opcode_bit: u8 = kani::any();
    let lba: u64 = kani::any();
    let count: u16 = kani::any();
    let buffer_id: u32 = kani::any();
    let deadline: u64 = kani::any();
    let opcode = if opcode_bit == 0 {
        Opcode::Read
    } else {
        Opcode::Write
    };
    BlockRequest::new(
        opcode,
        lba % PROOF_LBA_BOUND,
        count % PROOF_COUNT_BOUND + 1,
        buffer_id,
        deadline % PROOF_DEADLINE_BOUND,
    )
}

/// Harness: FIFO conservation. Four symbolic valid requests are
/// enqueued in order; a fifth is rejected with the typed QueueFull
/// error and byte-identical state; the four pops return exactly the
/// enqueued requests in exactly the submission order with pairwise
/// distinct minted identifiers; a further pop fails closed with the
/// typed SubmissionEmpty error and no mutation.
// CEP:ID: CS-e16
// CEP:WHAT: Proves enqueue-to-pop FIFO conservation with field equality, distinct identifier minting, and transactional full-ring and empty-ring rejections.
// CEP:WHY: Discharges the submission-queue conservation contract (design.md 6.1; CIV-REQ storage chapter): what was enqueued in order pops in order, nothing else pops, capacity rejections mutate nothing, and every dispatched request carries a fresh identifier.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: four-entry rings and slots, symbolic request fields masked to the declared windows (address below eight, count one-to-four, full symbolic buffer identifier, deadline below sixteen); the unwind bound covers the construction and snapshot loops plus the pairwise identifier scan.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-block --harness proof_enqueue_dequeue_conservation; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_enqueue_dequeue_conservation() {
    let mut submit = [SubmitSlot::empty(); PROOF_SUBMIT];
    let mut slots = [RequestSlot::empty(); PROOF_SLOTS];
    let mut completions = [Completion::empty(); PROOF_COMPLETIONS];
    let mut queue =
        BlockQueue::new(&mut submit, &mut slots, &mut completions, PROOF_BLOCK_SIZE).unwrap();

    let mut requests = [BlockRequest::empty(); PROOF_SUBMIT];
    let mut index = 0;
    while index < PROOF_SUBMIT {
        requests[index] = symbolic_request();
        index += 1;
    }
    index = 0;
    while index < PROOF_SUBMIT {
        assert!(queue.enqueue(&requests[index]).is_ok());
        assert_eq!(queue.pending_len(), index + 1);
        index += 1;
    }

    let extra = symbolic_request();
    let full_before = snapshot(&queue);
    assert_eq!(
        queue.enqueue(&extra).unwrap_err(),
        BlockError::QueueFull,
        "a full ring must reject with the typed error"
    );
    assert_eq!(
        snapshot(&queue),
        full_before,
        "a full-ring rejection mutated the queue"
    );

    let mut ids = [RequestId::from_raw(0); PROOF_SLOTS];
    index = 0;
    while index < PROOF_SUBMIT {
        let (id, request) = queue.pop_front().unwrap();
        assert_eq!(request, requests[index], "pop broke FIFO order or fields");
        ids[index] = id;
        index += 1;
    }
    let mut outer = 0;
    while outer < PROOF_SLOTS {
        let mut inner = outer + 1;
        while inner < PROOF_SLOTS {
            assert_ne!(
                ids[outer], ids[inner],
                "a slot minted a colliding identifier"
            );
            inner += 1;
        }
        outer += 1;
    }

    let drained_before = snapshot(&queue);
    assert_eq!(
        queue.pop_front().unwrap_err(),
        BlockError::SubmissionEmpty,
        "a drained ring must fail closed"
    );
    assert_eq!(
        snapshot(&queue),
        drained_before,
        "an empty-ring rejection mutated the queue"
    );
}
