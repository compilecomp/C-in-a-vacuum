// CEP:FILE: source/kernel/civ-block/src/scheduler.rs
// CEP:WHAT: The merged scheduler submission path of the block queue: the read-only elevator merge decision over the FIFO pending view with deterministic first-partner selection, the submitting wrapper that validates then coalesces in place or enqueues, and the in-place merged-geometry rewrite that preserves the partner's sequence, buffer identifier, and the earlier deadline.
// CEP:WHY: design.md 6.1 (I/O scheduler, request merger) requires coalescing of physically adjacent transfers before dispatch without reordering the queue and without consuming a new ring entry; isolating the scheduler path in its own domain file keeps the queue's ring and validator surfaces below the 800-line atomic-file bound while keeping the merged path's no-reordering and barrier-position contracts in one place (threat model TM-2: the candidate's fields are unvalidated until the submitting wrapper validates them).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: submit returns the request-validation errors and QueueFull (only when no partner merges); every rejection leaves the queue byte-identical (validation and the read-only decision precede the first mutation). merge_decision is pure and cannot fail.
// CEP:ASSUMES: The pending view is the submission ring in FIFO order (the queue's own bookkeeping); the merged geometry comes from this queue's own merge decision; the candidate is unvalidated until submit validates it against the queue's block size.
// CEP:COST: O(pending) for the decision with early exit at the first mergeable partner, plus O(1) for the in-place apply or the enqueue.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-block/tests/block_tests.rs (test_merge_adjacency_exact_conditions); Kani harness proof_merge_adjacent_exact in source/kernel/civ-block/src/proofs_merge.rs.
// CEP:SECURITY: Threat model TM-2: the candidate's fields are untrusted caller input; the decision scan only reads queue state, and the submitting wrapper validates before the first mutation.

//! The elevator merge scheduler path of the block queue.

use crate::error::BlockError;
use crate::merge::{merged_geometry, pair_decision, MergeDecision, PairDecision};
use crate::queue::{BlockQueue, SubmitOutcome, SubmitSlot};
use crate::request::BlockRequest;

impl<'a> BlockQueue<'a> {
    /// The elevator merge decision for a candidate against the pending
    /// view, without mutating anything.
    ///
    /// The pending requests are scanned in FIFO order (lowest position
    /// first) and the first mergeable partner wins; the returned
    /// geometry is the exact merged `(lba, count)` (see
    /// [`merge::pair_decision`](crate::merge) for the exact
    /// conditions).
    // CEP:ID: CS-d126
    // CEP:WHAT: Computes the queue-level merge decision for one candidate over the FIFO pending view with deterministic first-partner selection.
    // CEP:WHY: design.md 6.1 request merger: at most one partner is chosen, deterministically (lowest queue position first), and no reordering happens; the read-only decision keeps the policy inspectable before the queue applies it.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NoMerge when no pending request satisfies the merge conditions; pure function, no state touched.
    // CEP:ASSUMES: The candidate is unvalidated (the decision does not require validity; the merged submission path validates first).
    // CEP:COST: O(pending); one scan with early exit at the first mergeable partner.
    // CEP:EVIDENCE: test_merge_adjacency_exact_conditions in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
    // CEP:SECURITY: Threat model TM-2: the candidate's fields are untrusted; the scan only reads queue state.
    pub fn merge_decision(&self, candidate: &BlockRequest) -> MergeDecision {
        let mut position = 0;
        while position < self.submit_len {
            let ring_index = (self.submit_head + position) % self.submit.len();
            let pending = self.submit[ring_index].request;
            let pair = pair_decision(candidate, &pending);
            if let PairDecision::Front = pair {
                let (lba, count) = merged_geometry(candidate, &pending, PairDecision::Front);
                return MergeDecision::MergeFront {
                    position,
                    lba,
                    count,
                };
            }
            if let PairDecision::Back = pair {
                let (lba, count) = merged_geometry(candidate, &pending, PairDecision::Back);
                return MergeDecision::MergeBack {
                    position,
                    lba,
                    count,
                };
            }
            position += 1;
        }
        MergeDecision::NoMerge
    }

    /// Submits one request through the I/O scheduler path: validate,
    /// decide the merge, and either coalesce into the partner (in
    /// place, no new ring entry, no reordering) or enqueue.
    ///
    /// The merged entry keeps the partner's submission sequence (the
    /// barrier position), the partner's buffer identifier (the earlier
    /// request's buffer owns the coalesced transfer; scatter-gather
    /// lists are the ticket CEP-133 integration), and the earlier of
    /// the two deadlines. A full ring still accepts a mergeable
    /// candidate (merging consumes no ring entry) and rejects a
    /// non-mergeable one with [`BlockError::QueueFull`].
    // CEP:ID: CS-d127
    // CEP:WHAT: Submits one request through the merged scheduler path with validation, deterministic merge application, and a typed full-ring rejection.
    // CEP:WHY: design.md 6.1 I/O scheduler and request merger: the merged path is the block layer's dispatch entry; keeping the partner's sequence preserves barrier order, and the in-place rewrite preserves FIFO order (no reordering).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the request-validation errors and QueueFull (only when no partner merges); every rejection leaves the queue byte-identical.
    // CEP:ASSUMES: The candidate's fields are untrusted caller input (TM-2); the merged geometry comes from this queue's own merge decision.
    // CEP:COST: O(pending) for the decision plus O(1) for the apply or the enqueue.
    // CEP:EVIDENCE: test_submit_merged_into_full_ring_lowest_position in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
    // CEP:SECURITY: Threat model TM-2: validation precedes every mutation; the merged write happens only after a successful decision.
    pub fn submit(&mut self, request: &BlockRequest) -> Result<SubmitOutcome, BlockError> {
        request.validate(self.block_size)?;
        let decision = self.merge_decision(request);
        match decision {
            MergeDecision::NoMerge => {
                self.enqueue(request)?;
                Ok(SubmitOutcome::Queued)
            }
            MergeDecision::MergeFront {
                position,
                lba,
                count,
            } => {
                self.apply_merge(request, position, lba, count);
                Ok(SubmitOutcome::Merged {
                    position,
                    lba,
                    count,
                })
            }
            MergeDecision::MergeBack {
                position,
                lba,
                count,
            } => {
                self.apply_merge(request, position, lba, count);
                Ok(SubmitOutcome::Merged {
                    position,
                    lba,
                    count,
                })
            }
        }
    }

    /// Rewrites the pending entry at one FIFO position with the merged
    /// geometry (crate-internal: the scheduler's apply step).
    // CEP:WHAT: Applies one merged geometry to the pending partner in place.
    // CEP:WHY: The merged transfer is the partner's request grown in place: same sequence (barrier order), same buffer identifier (the coalesced transfer's buffer), the earlier deadline (fail-safe timeout), and the merged geometry; in-place rewriting is the no-reordering contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for a position below pending_len (the decision's own precondition).
    // CEP:ASSUMES: The position and geometry come from this queue's merge decision.
    // CEP:COST: O(1); one ring read and one ring write.
    // CEP:EVIDENCE: merged-geometry tests in tests/block_tests.rs.
    fn apply_merge(
        &mut self,
        candidate: &BlockRequest,
        position: usize,
        merged_lba: u64,
        merged_count: u16,
    ) {
        let ring_index = (self.submit_head + position) % self.submit.len();
        let pending = self.submit[ring_index];
        let deadline = core::cmp::min(candidate.deadline(), pending.request.deadline());
        self.submit[ring_index] = SubmitSlot {
            request: BlockRequest::new(
                pending.request.opcode(),
                merged_lba,
                merged_count,
                pending.request.buffer_id(),
                deadline,
            ),
            sequence: pending.sequence,
        };
    }
}
