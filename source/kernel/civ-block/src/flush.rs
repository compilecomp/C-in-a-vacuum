// CEP:FILE: source/kernel/civ-block/src/flush.rs
// CEP:WHAT: The flush ordering barrier: the pure predicates over the queue's submission ring and request slots that decide whether retiring one request would violate the barrier order (an in-flight flush blocks every later request; a flush retires only after every earlier request completed).
// CEP:WHY: design.md 6.1 (flush manager): a Flush request placed in the queue is an ordering barrier — requests submitted before it must complete before it, requests submitted after it must not complete before it; the gate is enforced through the single completion validator (every retire path consults it), so the invariant holds for device completions, timeouts, and cancellations alike.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The predicates are total and pure; a refusal surfaces at the queue boundary as BlockError::BarrierViolation with no state mutation.
// CEP:ASSUMES: Submission sequences are stamped monotonically at enqueue (wrapping at the u64 ceiling, the recorded residual); the submission ring is FIFO, so a popped request's sequence is at or above every previously popped sequence's; the pending view order is the FIFO order.
// CEP:COST: O(pending + slots) per gate evaluation: one scan of the pending view and one scan of the slot array.
// CEP:EVIDENCE: barrier tests in source/kernel/civ-block/tests/block_tests.rs; Kani harness proof_flush_barrier_order in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Threat model TM-1: the gate is what makes an out-of-order completion from a malicious device fail closed instead of reordering durable writes.

//! The flush ordering barrier predicates.

use crate::queue::{RequestSlot, SlotState, SubmitSlot};

/// Whether any pending (queued, not yet popped) request was submitted
/// before a sequence number.
///
/// Used by the flush gate: a flush may not retire while any earlier
/// submitted request is still queued. Under the FIFO pop discipline
/// this is unreachable for a popped flush (everything enqueued earlier
/// was popped earlier); the check is kept as defense in depth against
/// future pop policies that reorder (the scheduler integration of
/// ticket CEP-134 territory).
// CEP:WHAT: Reports whether an earlier-submitted request is still queued.
// CEP:WHY: The flush barrier's first half: a flush completing before an earlier request has even reached the device would void the barrier; scanning the pending view in FIFO order keeps the predicate exact over the ring layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate (false on an empty pending view).
// CEP:ASSUMES: The submit ring is (backing, head, len) with pending entries at (head + offset) modulo the backing length.
// CEP:COST: O(pending); one scan with early exit.
// CEP:EVIDENCE: barrier tests in tests/block_tests.rs.
// CEP:SECURITY: The sequence comparison is the ordering witness; no untrusted field is trusted here beyond the queue's own bookkeeping.
pub(crate) fn earlier_queued(
    submit: &[SubmitSlot],
    head: usize,
    len: usize,
    sequence: u64,
) -> bool {
    let capacity = submit.len();
    let mut offset = 0;
    while offset < len {
        let ring_index = (head + offset) % capacity;
        if submit[ring_index].sequence < sequence {
            return true;
        }
        offset += 1;
    }
    false
}

/// Whether any in-flight request was submitted before a sequence
/// number.
// CEP:WHAT: Reports whether an earlier-submitted request is still in flight.
// CEP:WHY: The flush barrier's first half for popped requests: a flush may retire only after every earlier request completed (an in-flight earlier request has not); one scan of the slot array keeps the predicate exact.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate (false when no in-flight slot precedes the sequence).
// CEP:ASSUMES: The slot array is the queue's outstanding set; the sequence is the retiring request's.
// CEP:COST: O(slots); one scan with early exit.
// CEP:EVIDENCE: barrier tests in tests/block_tests.rs; Kani harness proof_flush_barrier_order.
pub(crate) fn earlier_inflight(slots: &[RequestSlot], sequence: u64) -> bool {
    let mut index = 0;
    while index < slots.len() {
        if slots[index].state == SlotState::InFlight && slots[index].sequence < sequence {
            return true;
        }
        index += 1;
    }
    false
}

/// Whether an in-flight flush was submitted before a sequence number.
// CEP:WHAT: Reports whether an earlier-submitted flush is still in flight.
// CEP:WHY: The flush barrier's second half: no request submitted after a flush may complete before the flush retires; one scan for in-flight flushes with earlier sequences is that exact condition.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate (false when no in-flight flush precedes the sequence).
// CEP:ASSUMES: The slot array is the queue's outstanding set.
// CEP:COST: O(slots); one scan with early exit.
// CEP:EVIDENCE: barrier tests in tests/block_tests.rs; Kani harness proof_flush_barrier_order.
// CEP:SECURITY: This predicate is the TM-1 gate: a device completing a post-flush request early is refused.
pub(crate) fn blocking_flush_inflight(slots: &[RequestSlot], sequence: u64) -> bool {
    let mut index = 0;
    while index < slots.len() {
        if slots[index].state == SlotState::InFlight
            && slots[index].request.is_flush()
            && slots[index].sequence < sequence
        {
            return true;
        }
        index += 1;
    }
    false
}

/// Whether the barrier permits retiring one request.
///
/// The exact gate, applied uniformly by the completion validator (the
/// device completion, timeout, and cancel paths):
///
/// - retiring any request R is refused while some in-flight flush was
///   submitted before R (R must not complete before that flush);
/// - retiring a flush F is additionally refused while any request
///   submitted before F is still queued or in flight (F must complete
///   only after every earlier request completed).
///
/// A refusal mutates nothing; the queue surfaces it as
/// [`BlockError::BarrierViolation`](crate::BlockError::BarrierViolation).
// CEP:ID: CS-d123
// CEP:WHAT: Evaluates the flush ordering barrier for retiring one request over the queue's pending view and slot array.
// CEP:WHY: design.md 6.1 flush manager: the ordering law is one pure predicate shared by every retire path, so device completions, timeout scans, and cancellations cannot disagree about barrier order; the sequence-based comparison makes the law exact (strict submission order, not pop order or array position).
// CEP:STATUS: complete
// CEP:FAILURE: Returns false (refusal) whenever retiring would violate the order above; pure function, no state touched.
// CEP:ASSUMES: The submit ring is (backing, head, len) in FIFO order; sequences are the queue's stamped bookkeeping; the retiring request's own slot is not yet retired (the caller evaluates before mutation).
// CEP:COST: O(pending + slots); two scans with early exits (the second only for flush retirement).
// CEP:EVIDENCE: test_flush_barrier_rejects_out_of_order_completion and test_scan_timeouts_barrier_gated_batch in tests/block_tests.rs; Kani harness proof_flush_barrier_order (accepted iff every earlier request completed).
// CEP:SECURITY: Threat model TM-1: out-of-order device completions fail closed here; TM-2: the gate reads only the queue's internal bookkeeping, never caller arguments.
pub(crate) fn barrier_permits_retire(
    submit: &[SubmitSlot],
    submit_head: usize,
    submit_len: usize,
    slots: &[RequestSlot],
    sequence: u64,
    is_flush: bool,
) -> bool {
    if blocking_flush_inflight(slots, sequence) {
        return false;
    }
    if is_flush {
        if earlier_queued(submit, submit_head, submit_len, sequence) {
            return false;
        }
        if earlier_inflight(slots, sequence) {
            return false;
        }
    }
    true
}
