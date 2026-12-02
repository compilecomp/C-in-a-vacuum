// CEP:FILE: source/kernel/civ-block/src/queue.rs
// CEP:WHAT: The block queue: the bounded FIFO submission ring over caller backing, the outstanding request slots with their generation counters, the completion ring, the generation-stamped identifier mint, the fail-closed completion validator (unknown, stale, and duplicate rejections; flush barrier; kernel-minted Timeout and Cancelled statuses), and the deadline-exact timeout scan; the merged scheduler submission path lives in src/scheduler.rs.
// CEP:WHY: design.md 6.1 (submission queues, completion queues, request merger, flush manager, error recovery, device timeout manager) and 5.3 (device input untrusted): the queue is the single authority that mints identifiers, validates untrusted completions, orders flush barriers, and fires timeouts, so every failure is typed and transactional (threat model TM-1 for completions, TM-2 for arguments).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every fallible method returns a typed BlockError with byte-identical queue state (all validation precedes the first mutation); the completion ring cannot overflow because the constructor requires one record capacity per request slot.
// CEP:ASSUMES: The caller owns all backing stores exclusively for the queue's lifetime (enforced by mutable borrows); the device model is external (pop_front hands requests out, complete injects completions); the submission sequence and slot generations wrap at their domain tops (the u64 sequence and u16 generation residuals recorded in the crate docs); the clock arrives as a caller-supplied now (the civ-time wiring is ticket CEP-134).
// CEP:COST: O(1) enqueue, pop, complete, cancel, expire, and drain; O(pending + slots) merged submission and timeout scan; O(slots) in-flight count; construction is O(backing) clearing passes.
// CEP:EVIDENCE: the adversarial matrix in source/kernel/civ-block/tests/block_tests.rs; Kani harnesses proof_enqueue_dequeue_conservation, proof_completion_validation_fail_closed, proof_flush_barrier_order, and proof_timeout_fire_exactness in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Threat model TM-1: completion identifiers and status words are untrusted device input, validated fail-closed with zero state mutation on rejection. TM-2: requests, positions, and clock readings are untrusted caller input, validated before any mutation.

//! The block queue: submission ring, outstanding slots, completion ring.

use crate::completion::{Completion, IoStatus};
use crate::error::BlockError;
use crate::flush::barrier_permits_retire;
use crate::request::{BlockRequest, RequestId};

/// The liveness state of one request slot.
///
/// `Free` slots hold no request; `InFlight` slots hold a request the
/// device model accepted; `Completed` slots hold a retired request
/// whose completion record awaits draining (the identifier is
/// duplicate-rejected until the drain frees the slot and advances its
/// generation).
// CEP:WHAT: The request slot liveness enum.
// CEP:WHY: The completion validator's three rejections (stale, duplicate, valid) map exactly onto the three states, making the fail-closed classification structural.
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: none.
// CEP:COST: O(1) compare.
// CEP:EVIDENCE: state-machine coverage in tests/block_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SlotState {
    /// The slot holds no request (the generation is the next one to mint).
    Free,
    /// The slot holds a request the device model accepted.
    InFlight,
    /// The slot holds a retired request whose record awaits draining.
    Completed,
}

/// One submission-ring entry: the queued request plus the submission
/// sequence the queue stamped at enqueue time.
///
/// Plain Copy data; the fields are crate-visible so only the queue can
/// stamp sequences, which is what makes the flush barrier's ordering
/// witness unforgeable.
// CEP:WHAT: The submission ring entry record.
// CEP:WHY: design.md 6.1 submission queues: a pending request is the caller's geometry plus the queue's ordering stamp; separating the two keeps the barrier's sequence authority inside the crate.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Field semantics are enforced by the queue (sequences are stamped only at enqueue).
// CEP:COST: O(1); Copy type with no drop glue.
// CEP:EVIDENCE: FIFO conservation tests in tests/block_tests.rs; Kani harness proof_enqueue_dequeue_conservation.
// CEP:SECURITY: The sequence field is queue-internal bookkeeping; callers cannot forge it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubmitSlot {
    pub(crate) request: BlockRequest,
    pub(crate) sequence: u64,
}

impl SubmitSlot {
    /// The empty entry value for backing-store initialization.
    // CEP:WHAT: Constructs the empty submission slot.
    // CEP:WHY: Caller-provided ring memory must never surface as a pending request; one named initializer makes the contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Liveness is determined by the ring's length metadata, never by the entry contents.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: backing validation tests in tests/block_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            request: BlockRequest::empty(),
            sequence: 0,
        }
    }
}

/// One outstanding request slot: liveness state, the slot's live u16
/// generation (the identifier ABA stamp), the request data while it
/// lives, and the terminal status after retirement.
// CEP:WHAT: The outstanding request slot record.
// CEP:WHY: design.md 6.1 completion queues and error recovery: the slot is where the request lives between device acceptance and completion draining, and its generation counter is what makes retired identifiers fail closed (the civ-proc pattern).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Field semantics are enforced by the queue; the generation advances only when the slot drains.
// CEP:COST: O(1); Copy type with no drop glue.
// CEP:EVIDENCE: identifier lifecycle tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
// CEP:SECURITY: The generation field is queue-internal; a caller cannot forge a live slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestSlot {
    pub(crate) state: SlotState,
    pub(crate) generation: u16,
    pub(crate) request: BlockRequest,
    pub(crate) sequence: u64,
    pub(crate) status: IoStatus,
}

impl RequestSlot {
    /// The empty slot value for backing-store initialization (free,
    /// generation zero).
    // CEP:WHAT: Constructs the empty request slot.
    // CEP:WHY: Caller-provided slot memory must never surface as an in-flight or completed request; one named initializer makes the contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Liveness is determined by the state field, never by the other contents.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: backing validation tests in tests/block_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            state: SlotState::Free,
            generation: 0,
            request: BlockRequest::empty(),
            sequence: 0,
            status: IoStatus::Success,
        }
    }
}

/// The outcome of a merged submission.
// CEP:WHAT: The submission outcome enum.
// CEP:WHY: design.md 6.1 I/O scheduler: the caller must know whether its request was enqueued as a new pending entry or coalesced into an existing one (and which entry grew to what geometry) to account buffers and completions.
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: The position indexes the pending (FIFO) view of the submission ring.
// CEP:COST: O(1) value.
// CEP:EVIDENCE: merged-submission tests in tests/block_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SubmitOutcome {
    /// The request was enqueued as a new pending entry.
    Queued,
    /// The request was coalesced into the pending entry at `position`.
    Merged {
        /// The grown entry's position in the pending (FIFO) view.
        position: usize,
        /// The merged transfer's logical block address.
        lba: u64,
        /// The merged transfer's block count.
        count: u16,
    },
}

/// Complete read-only state witness for the transactionality property:
/// (next sequence, submission head, submission length, submission
/// entries, request slots, completion head, completion length,
/// completion records).
// CEP:WHAT: The state-witness type alias of the block queue.
// CEP:WHY: The transactionality property compares queue state after a failed operation against state before it, field by field and entry by entry; one total read-only witness keeps the property checkable without exposing any mutation (the civ-time pattern).
// CEP:STATUS: complete
// CEP:FAILURE: none; read-only type alias.
// CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
// CEP:COST: O(total backing) per owned snapshot (test-side copying).
// CEP:EVIDENCE: transactionality assertions across tests/block_tests.rs.
pub type QueueState<'a> = (
    u64,
    usize,
    usize,
    &'a [SubmitSlot],
    &'a [RequestSlot],
    usize,
    usize,
    &'a [Completion],
);

/// The block queue over caller-provided backing: a bounded FIFO
/// submission ring, an array of outstanding request slots, and a
/// bounded FIFO completion ring.
///
/// The lifecycle: [`enqueue`](BlockQueue::enqueue) or
/// [`submit`](BlockQueue::submit) places a validated request on the
/// submission ring; [`pop_front`](BlockQueue::pop_front) hands the
/// oldest pending request to the device model and mints its
/// generation-stamped identifier; the device injects completions
/// through [`complete`](BlockQueue::complete) (untrusted identifier
/// and status word, both validated fail-closed); the kernel can
/// withdraw or fail requests through [`cancel`](BlockQueue::cancel)
/// and [`expire_request`](BlockQueue::expire_request) or the batch
/// [`scan_timeouts`](BlockQueue::scan_timeouts); and the filesystem
/// layer drains finished records with
/// [`pop_completion`](BlockQueue::pop_completion), which frees the
/// request slot and advances its generation so the retired identifier
/// fails closed forever after.
///
/// The queue holds no clock: every time-domain argument (`now`) is
/// caller-supplied, and wiring it to the civ-time clock and the
/// scheduler tick is the declared integration of ticket CEP-134.
// CEP:WHAT: The block queue data structure: caller-owned submission ring, request slots, and completion ring, with the identifier mint, the completion validator, the flush barrier gate, and the timeout scan.
// CEP:WHY: design.md 6.1 block layer: the queue is the bounded, allocation-free core every driver port (ticket CEP-132) drives; caller-provided backing (CIV-REQ-006) keeps the crate heap-free and host-testable.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure fails only through the typed errors of its methods.
// CEP:ASSUMES: Single-owner discipline enforced by the mutable backing borrows; the device model is external; the sequence and generation counters wrap at their domain tops (the recorded residuals).
// CEP:COST: O(1) core operations; O(pending + slots) merged submission and timeout scan; O(backing) construction.
// CEP:EVIDENCE: adversarial tests in tests/block_tests.rs; Kani harnesses in src/proofs.rs.
// CEP:SECURITY: Fields are crate-visible only for the state witness and proof harnesses; no field is public, so ring metadata and generations cannot be forged outside the crate.
#[derive(Debug)]
pub struct BlockQueue<'a> {
    pub(crate) submit: &'a mut [SubmitSlot],
    pub(crate) submit_head: usize,
    pub(crate) submit_len: usize,
    pub(crate) slots: &'a mut [RequestSlot],
    pub(crate) completions: &'a mut [Completion],
    pub(crate) completion_head: usize,
    pub(crate) completion_len: usize,
    pub(crate) next_sequence: u64,
    pub(crate) block_size: u64,
}

impl<'a> BlockQueue<'a> {
    /// Validates the backing stores and block size, clears every entry,
    /// and builds the empty queue.
    ///
    /// The exact construction contract:
    ///
    /// - `block_size` must be nonzero
    ///   ([`BlockError::InvalidArgument`]);
    /// - the submission and slot backings must be nonempty
    ///   ([`BlockError::RingTooSmall`]);
    /// - the completion backing must hold at least as many records as
    ///   there are request slots ([`BlockError::RingTooSmall`]): every
    ///   outstanding request can retire before any drain, so this is
    ///   the exact capacity invariant that keeps `retire` from ever
    ///   overflowing the completion ring.
    ///
    /// The clearing passes overwrite every backing entry, so no stale
    /// caller memory can surface as a pending request, a live slot, or
    /// a completion record.
    // CEP:ID: CS-d124
    // CEP:WHAT: Constructs an empty block queue over validated caller backings with one clearing pass per ring.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the clearing pass discharges the no-stale-entry obligation for caller-supplied memory (byte-identical state comparisons and no disclosure of previous contents, design.md 5.3 and CIV-REQ-006).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a zero block size and RingTooSmall for an empty submission or slot backing or a completion backing shorter than the slot backing; no state exists on error.
    // CEP:ASSUMES: The caller owns each backing exclusively for the queue's lifetime; enforced by the mutable borrows.
    // CEP:COST: O(submit + slots + completions) clearing passes; allocation-free.
    // CEP:EVIDENCE: test_new_rejects_invalid_backing_and_block_size in tests/block_tests.rs.
    // CEP:SECURITY: Threat model TM-2: backing contents and sizes are untrusted caller input; after construction no entry can surface a request the caller did not submit.
    pub fn new(
        submit: &'a mut [SubmitSlot],
        slots: &'a mut [RequestSlot],
        completions: &'a mut [Completion],
        block_size: u64,
    ) -> Result<Self, BlockError> {
        if block_size == 0 {
            return Err(BlockError::InvalidArgument);
        }
        if submit.is_empty() || slots.is_empty() {
            return Err(BlockError::RingTooSmall);
        }
        if completions.len() < slots.len() {
            return Err(BlockError::RingTooSmall);
        }
        let mut index = 0;
        while index < submit.len() {
            submit[index] = SubmitSlot::empty();
            index += 1;
        }
        index = 0;
        while index < slots.len() {
            slots[index] = RequestSlot::empty();
            index += 1;
        }
        index = 0;
        while index < completions.len() {
            completions[index] = Completion::empty();
            index += 1;
        }
        Ok(Self {
            submit,
            submit_head: 0,
            submit_len: 0,
            slots,
            completions,
            completion_head: 0,
            completion_len: 0,
            next_sequence: 0,
            block_size,
        })
    }

    /// The device block size this queue validates requests against.
    // CEP:WHAT: Returns the queue's block size.
    // CEP:WHY: The submission validation and the byte-length check are parameterized by the device geometry; the accessor keeps the parameter observable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: block-size assertions in tests/block_tests.rs.
    #[inline]
    pub const fn block_size(&self) -> u64 {
        self.block_size
    }

    /// The submission ring's capacity (backing length).
    // CEP:WHAT: Returns the submission ring capacity.
    // CEP:WHY: The caller sizes its submission batches against the ring bound (CIV-REQ-006 bounded state).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions in tests/block_tests.rs.
    #[inline]
    pub const fn submit_capacity(&self) -> usize {
        self.submit.len()
    }

    /// The request slot array's capacity (maximum outstanding requests).
    // CEP:WHAT: Returns the outstanding slot capacity.
    // CEP:WHY: The caller bounds its command depth against the slot count; pop_front fails closed at the bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: OutstandingFull coverage in tests/block_tests.rs.
    #[inline]
    pub const fn slot_capacity(&self) -> usize {
        self.slots.len()
    }

    /// The number of pending requests on the submission ring.
    // CEP:WHAT: Returns the pending request count.
    // CEP:WHY: The scheduler's backpressure signal (design.md 6.1 I/O scheduler).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions across the test matrix.
    #[inline]
    pub const fn pending_len(&self) -> usize {
        self.submit_len
    }

    /// The number of completion records awaiting draining.
    // CEP:WHAT: Returns the completion ring's record count.
    // CEP:WHY: The drain side's poll signal (design.md 6.1 completion queues).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions across the test matrix.
    #[inline]
    pub const fn completions_len(&self) -> usize {
        self.completion_len
    }

    /// The next submission sequence the queue will stamp (the ordering
    /// witness counter).
    // CEP:WHAT: Returns the next submission sequence.
    // CEP:WHY: The flush barrier orders by stamped sequence; the accessor exposes the counter for diagnostics and the state witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter wraps at the u64 domain top (the recorded residual).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: sequence assertions across the test matrix.
    #[inline]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// The number of requests currently in flight (accepted by the
    /// device model, not yet retired).
    // CEP:WHAT: Returns the in-flight request count.
    // CEP:WHY: The timeout scan's and the caller's depth accounting (design.md 6.1 device timeout manager).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the slot scan.
    // CEP:ASSUMES: none.
    // CEP:COST: O(slots); one scan.
    // CEP:EVIDENCE: count assertions across the test matrix.
    pub fn inflight_count(&self) -> usize {
        let mut total = 0;
        let mut index = 0;
        while index < self.slots.len() {
            if self.slots[index].state == SlotState::InFlight {
                total += 1;
            }
            index += 1;
        }
        total
    }

    /// The pending request at one position of the FIFO view (position
    /// zero pops next).
    // CEP:WHAT: Returns one pending request by FIFO position.
    // CEP:WHY: The merge policy's read-only view and the caller's merged-geometry accounting both index the pending order (design.md 6.1 request merger).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for a position at or beyond pending_len; no state is touched.
    // CEP:ASSUMES: The position is untrusted caller input (TM-2).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: pending-view assertions in tests/block_tests.rs.
    pub fn pending_at(&self, position: usize) -> Option<BlockRequest> {
        if position >= self.submit_len {
            return None;
        }
        let ring_index = (self.submit_head + position) % self.submit.len();
        Some(self.submit[ring_index].request)
    }

    /// Enqueues one validated request as a new pending entry.
    ///
    /// Validation runs first ([`BlockRequest::validate`] against the
    /// queue's block size); a full ring then rejects with
    /// [`BlockError::QueueFull`]. Every rejection is transactional:
    /// the queue state is byte-identical after the error.
    // CEP:ID: CS-d125
    // CEP:WHAT: Enqueues one request with fail-closed validation and a typed full-ring rejection, mutating only on success.
    // CEP:WHY: design.md 6.1 submission queues: the plain enqueue path (the scheduler's merged path builds on it) must be O(1), typed at capacity, and transactional (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the request-validation errors (InvalidCount, InvalidFlush, AddressOverflow, ByteOverflow) and QueueFull; every rejection leaves the queue byte-identical.
    // CEP:ASSUMES: The request's fields are untrusted caller input (TM-2).
    // CEP:COST: O(1); one validation, one bounds check, one ring write, two counter updates.
    // CEP:EVIDENCE: test_fifo_order_and_queue_full_transactional and test_enqueue_rejects_invalid_requests in tests/block_tests.rs; Kani harness proof_enqueue_dequeue_conservation.
    // CEP:SECURITY: Threat model TM-2: validation precedes the first mutation.
    pub fn enqueue(&mut self, request: &BlockRequest) -> Result<(), BlockError> {
        request.validate(self.block_size)?;
        if self.submit_len == self.submit.len() {
            return Err(BlockError::QueueFull);
        }
        let tail = (self.submit_head + self.submit_len) % self.submit.len();
        self.submit[tail] = SubmitSlot {
            request: *request,
            sequence: self.next_sequence,
        };
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.submit_len += 1;
        Ok(())
    }

    /// Pops the oldest pending request, places it in a free request
    /// slot, and mints its generation-stamped identifier.
    ///
    /// This is the hand-off to the device model: the returned
    /// `(identifier, request)` pair is what travels to the device, and
    /// the identifier is what a completion must carry back. The slot
    /// keeps the request and its deadline for the timeout scan.
    // CEP:ID: CS-d128
    // CEP:WHAT: Pops the FIFO front into a free slot and mints the generation-stamped request identifier.
    // CEP:WHY: design.md 6.1 submission queues and completion queues: the pop is the dispatch point where the queue's authority mints the identifier (the ABA pattern: the slot's live generation packed above its index), so every later completion is checkable against exactly this mint.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SubmissionEmpty when no request is pending and OutstandingFull when no slot is free; both rejections leave the queue byte-identical.
    // CEP:ASSUMES: The device model is the only caller of the pop (single-owner discipline).
    // CEP:COST: O(slots) for the first-fit free-slot scan plus O(1) for the mint and the ring advance; allocation-free.
    // CEP:EVIDENCE: test_fifo_order_and_queue_full_transactional in tests/block_tests.rs; Kani harnesses proof_enqueue_dequeue_conservation and proof_flush_barrier_order.
    // CEP:SECURITY: The minted identifier is unique among live identifiers by the generation invariant; the free-slot first-fit scan is the pop cost site (the intrusive-free-list optimization is deferred with the port of ticket CEP-132).
    pub fn pop_front(&mut self) -> Result<(RequestId, BlockRequest), BlockError> {
        if self.submit_len == 0 {
            return Err(BlockError::SubmissionEmpty);
        }
        let slot_index = match self.find_free_slot() {
            Some(index) => index,
            None => return Err(BlockError::OutstandingFull),
        };
        let pending = self.submit[self.submit_head];
        let generation = self.slots[slot_index].generation;
        let id = RequestId::pack(slot_index as u32, generation);
        self.slots[slot_index] = RequestSlot {
            state: SlotState::InFlight,
            generation,
            request: pending.request,
            sequence: pending.sequence,
            status: IoStatus::Success,
        };
        self.submit_head = (self.submit_head + 1) % self.submit.len();
        self.submit_len -= 1;
        Ok((id, pending.request))
    }

    /// Finds the first free request slot (first-fit).
    // CEP:WHAT: Scans the slot array for the first free slot.
    // CEP:WHY: The pop path needs a free slot; first-fit is deterministic and keeps the scan's cost disclosed (the O(slots) bound is the documented pop cost).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None when every slot is InFlight or Completed (the pop then fails closed with OutstandingFull).
    // CEP:ASSUMES: none.
    // CEP:COST: O(slots); one scan.
    // CEP:EVIDENCE: OutstandingFull coverage in tests/block_tests.rs.
    fn find_free_slot(&self) -> Option<usize> {
        let mut index = 0;
        while index < self.slots.len() {
            if self.slots[index].state == SlotState::Free {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Injects one device completion: an untrusted identifier and an
    /// untrusted status word (threat model TM-1).
    ///
    /// The validation order is fixed and each rejection is
    /// transactional (byte-identical queue state):
    ///
    /// 1. the status word must decode
    ///    ([`BlockError::InvalidStatus`] otherwise; the kernel-minted
    ///    Timeout and Cancelled words never decode);
    /// 2. the identifier must be well-formed and address a slot
    ///    ([`BlockError::UnknownCompletion`]);
    /// 3. the slot must hold the identifier's live generation
    ///    ([`BlockError::StaleCompletion`] for a retired or
    ///    never-minted identifier);
    /// 4. the request must still be in flight
    ///    ([`BlockError::DuplicateCompletion`] for an
    ///    already-completed, undrained request);
    /// 5. the flush ordering barrier must permit the retirement
    ///    ([`BlockError::BarrierViolation`]).
    ///
    /// On success the request retires with the decoded status and its
    /// completion record lands on the completion ring.
    // CEP:ID: CS-d129
    // CEP:WHAT: Validates and applies one untrusted device completion with the fixed fail-closed check order and transactional rejections.
    // CEP:WHY: design.md 5.3 (device input untrusted) and 6.1 completion queues: a malicious device (TM-1) must not be able to forge identifiers, resurrect retired requests, double-complete, claim kernel failure statuses, or reorder durable writes across a flush barrier; the fixed order makes every rejection deterministic and mutation-free.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidStatus, UnknownCompletion, StaleCompletion, DuplicateCompletion, or BarrierViolation per the check order above; every rejection leaves the queue byte-identical.
    // CEP:ASSUMES: Both arguments are untrusted device input (TM-1).
    // CEP:COST: O(1) validation plus O(pending + slots) barrier evaluation.
    // CEP:EVIDENCE: test_completion_rejects_forged_stale_duplicate and test_flush_barrier_rejects_out_of_order_completion in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed (symbolic identifier over the full u48 domain and status word over the full u16 space).
    // CEP:SECURITY: Threat model TM-1: the entire surface of this function is the untrusted completion path; zero state mutation on every rejection is the fail-closed contract.
    pub fn complete(
        &mut self,
        id: RequestId,
        device_status: u16,
    ) -> Result<Completion, BlockError> {
        let status = IoStatus::from_device_word(device_status)?;
        let slot_index = self.resolve_slot(id)?;
        self.retire_checked(slot_index, status)
    }

    /// Withdraws one in-flight request by identifier with a
    /// kernel-minted `Cancelled` status.
    ///
    /// The identifier validation and the flush barrier apply exactly as
    /// for device completions; cancelling a request submitted after an
    /// in-flight flush is refused with [`BlockError::BarrierViolation`]
    /// (a cancellation is a completion for ordering purposes).
    // CEP:WHAT: Cancels one in-flight request through the same fail-closed identifier and barrier validation.
    // CEP:WHY: design.md 6.1 error recovery: the kernel must be able to withdraw requests (for example when their owner dies) without letting the withdrawal forge identifiers or break barrier order; reusing the completion validator guarantees the two paths can never disagree.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the identifier rejections and BarrierViolation exactly as complete does; every rejection leaves the queue byte-identical.
    // CEP:ASSUMES: The identifier is untrusted input (a caller may hold a stale handle, TM-2).
    // CEP:COST: O(1) validation plus O(pending + slots) barrier evaluation.
    // CEP:EVIDENCE: test_device_status_words_and_cancel_lifecycle in tests/block_tests.rs.
    // CEP:SECURITY: Threat model TM-2: stale handles fail closed with typed errors.
    pub fn cancel(&mut self, id: RequestId) -> Result<Completion, BlockError> {
        let slot_index = self.resolve_slot(id)?;
        self.retire_checked(slot_index, IoStatus::Cancelled)
    }

    /// Fails one in-flight request by identifier when its deadline has
    /// passed: the timeout fires exactly when `deadline < now`.
    ///
    /// The boundary is exact: `now == deadline` does not fire (the
    /// error is [`BlockError::DeadlineNotReached`], transactional), and
    /// the request retires with the kernel-minted `Timeout` status
    /// after passing the same identifier and barrier validation as a
    /// device completion.
    // CEP:ID: CS-d130
    // CEP:WHAT: Times out one in-flight request with the exact deadline boundary and the shared fail-closed retire validation.
    // CEP:WHY: design.md 6.1 device timeout manager: the per-request timeout path must fire exactly at the deadline boundary (strict less-than, pinned by the Kani harness), never twice (the identifier fails closed after the first firing), and through the shared barrier gate so timeout completions cannot reorder durable writes.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the identifier rejections, DeadlineNotReached when now is at or before the deadline, and BarrierViolation when the barrier refuses; every rejection leaves the queue byte-identical.
    // CEP:ASSUMES: The now reading is untrusted caller input (the civ-time clock wiring is ticket CEP-134).
    // CEP:COST: O(1) boundary check plus the shared validation cost.
    // CEP:EVIDENCE: test_timeout_boundary_exact_and_fail_closed in tests/block_tests.rs; Kani harness proof_timeout_fire_exactness.
    // CEP:SECURITY: Threat model TM-2: the clock reading is untrusted; the boundary check precedes every mutation.
    pub fn expire_request(&mut self, id: RequestId, now: u64) -> Result<Completion, BlockError> {
        let slot_index = self.resolve_slot(id)?;
        if self.slots[slot_index].request.deadline() >= now {
            return Err(BlockError::DeadlineNotReached);
        }
        self.retire_checked(slot_index, IoStatus::Timeout)
    }

    /// Scans every in-flight slot and fires a kernel-minted `Timeout`
    /// completion for each request whose `deadline < now` and whose
    /// retirement the flush barrier permits.
    ///
    /// The scan visits slots in array-index order; retiring one request
    /// inside a scan can unblock a later slot (an earlier request
    /// timing out unblocks the flush behind it), so a barrier-refused
    /// expired request is left in flight for a later scan. Liveness is
    /// bounded because every request carries a finite deadline: with a
    /// wedged device the whole outstanding set drains by the maximum
    /// deadline. The boundary is exact per request (fires iff
    /// `deadline < now`) and no request fires twice (the identifier
    /// fails closed after the first firing).
    // CEP:ID: CS-d131
    // CEP:WHAT: Batch timeout scan with the exact per-request boundary and the flush barrier gate, counting the fired completions.
    // CEP:WHY: design.md 6.1 device timeout manager: the periodic scan is the driver-side timeout path this model hands to the port (ticket CEP-132); the barrier gate keeps the scan from completing post-flush requests before their flush, and the fired count is the pollable result.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (the barrier refusals are skips, not errors: the affected request stays in flight for a later scan).
    // CEP:ASSUMES: The now reading is untrusted caller input; the completion ring always has room by the construction invariant.
    // CEP:COST: O(slots) plus the per-fired barrier evaluation; one record write per fired request.
    // CEP:EVIDENCE: test_scan_timeouts_barrier_gated_batch in tests/block_tests.rs; Kani harness proof_timeout_fire_exactness.
    // CEP:SECURITY: Threat model TM-1: the scan retires requests only through the barrier-checked retire path, so a wedged device cannot leverage the timeout path to reorder durable writes.
    pub fn scan_timeouts(&mut self, now: u64) -> usize {
        let mut fired = 0;
        let mut index = 0;
        while index < self.slots.len() {
            let expired = self.slots[index].state == SlotState::InFlight
                && self.slots[index].request.deadline() < now;
            if expired {
                let slot = self.slots[index];
                let permitted = barrier_permits_retire(
                    self.submit,
                    self.submit_head,
                    self.submit_len,
                    self.slots,
                    slot.sequence,
                    slot.request.is_flush(),
                );
                if permitted {
                    self.retire(index, IoStatus::Timeout);
                    fired += 1;
                }
            }
            index += 1;
        }
        fired
    }

    /// Resolves one untrusted identifier to its slot index, fail-closed
    /// (crate-internal: the completion validator's first half).
    // CEP:WHAT: Validates one untrusted identifier against the slot array and returns the live slot index.
    // CEP:WHY: design.md 5.3 device input untrusted: the three rejections are structural (malformed or out-of-range is Unknown; a free slot or generation mismatch is Stale; a completed undrained slot is Duplicate), so the validator classifies before the barrier or any mutation runs.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns UnknownCompletion for out-of-domain or out-of-range identifiers, StaleCompletion for a free slot or generation mismatch, and DuplicateCompletion for an already-completed undrained request; pure read, no mutation.
    // CEP:ASSUMES: The identifier is untrusted device or caller input (TM-1/TM-2).
    // CEP:COST: O(1); one domain check, one bounds check, one generation compare, one state match.
    // CEP:EVIDENCE: test_completion_rejects_forged_stale_duplicate in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
    // CEP:SECURITY: Threat model TM-1: no truncation (out-of-domain bits reject whole) and no mutation on any rejection.
    fn resolve_slot(&self, id: RequestId) -> Result<usize, BlockError> {
        if !id.is_wellformed() {
            return Err(BlockError::UnknownCompletion);
        }
        let index = id.index() as usize;
        if index >= self.slots.len() {
            return Err(BlockError::UnknownCompletion);
        }
        if self.slots[index].generation != id.generation() {
            return Err(BlockError::StaleCompletion);
        }
        match self.slots[index].state {
            SlotState::Free => Err(BlockError::StaleCompletion),
            SlotState::Completed => Err(BlockError::DuplicateCompletion),
            SlotState::InFlight => Ok(index),
        }
    }

    /// Evaluates the flush barrier and retires one resolved in-flight
    /// slot (crate-internal: the completion validator's second half).
    // CEP:WHAT: Applies the barrier gate and retires one validated slot.
    // CEP:WHY: design.md 6.1 flush manager: every retire path (device completion, cancellation, per-request timeout) shares one gate, so barrier order cannot disagree between paths; the barrier runs after identifier resolution and before the first mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns BarrierViolation when the gate refuses; the rejection is transactional.
    // CEP:ASSUMES: The slot index came from resolve_slot (the slot is in flight).
    // CEP:COST: O(pending + slots) barrier evaluation plus O(1) retire.
    // CEP:EVIDENCE: test_flush_barrier_rejects_out_of_order_completion in tests/block_tests.rs; Kani harness proof_flush_barrier_order.
    fn retire_checked(
        &mut self,
        slot_index: usize,
        status: IoStatus,
    ) -> Result<Completion, BlockError> {
        let slot = self.slots[slot_index];
        let permitted = barrier_permits_retire(
            self.submit,
            self.submit_head,
            self.submit_len,
            self.slots,
            slot.sequence,
            slot.request.is_flush(),
        );
        if !permitted {
            return Err(BlockError::BarrierViolation);
        }
        Ok(self.retire(slot_index, status))
    }

    /// Retires one in-flight slot: writes the completion record onto
    /// the completion ring and marks the slot Completed
    /// (crate-internal: the mutation step, called only after the full
    /// validation chain).
    // CEP:WHAT: Retires one validated slot with one completion record write.
    // CEP:WHY: The retire mutation is the single producer of completion records and the single transition into the Completed state, so the duplicate-rejection and ring-capacity invariants have one site to verify.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for an in-flight slot after the validation chain (the completion ring has room by the construction invariant: records never outnumber slots).
    // CEP:ASSUMES: The slot is in flight, the barrier permitted the retirement, and completion_len < completion capacity (the constructor's RingTooSmall bound).
    // CEP:COST: O(1); one record write, one slot write, one counter update.
    // CEP:EVIDENCE: record assertions across the test matrix.
    fn retire(&mut self, slot_index: usize, status: IoStatus) -> Completion {
        let slot = self.slots[slot_index];
        let id = RequestId::pack(slot_index as u32, slot.generation);
        let record = Completion::filled(id, slot.request, status, slot.sequence);
        let tail = (self.completion_head + self.completion_len) % self.completions.len();
        self.completions[tail] = record;
        self.completion_len += 1;
        self.slots[slot_index] = RequestSlot {
            state: SlotState::Completed,
            generation: slot.generation,
            request: slot.request,
            sequence: slot.sequence,
            status,
        };
        record
    }

    /// Drains the oldest completion record: returns it, frees its
    /// request slot, and advances the slot's generation so every
    /// outstanding identifier for the retired request fails closed.
    // CEP:ID: CS-d132
    // CEP:WHAT: Drains one completion record and frees its slot with the generation advance.
    // CEP:WHY: design.md 6.1 completion queues: the drain is the filesystem layer's consumption point and the ABA half of the identifier mechanism (the generation advance makes every later completion or timeout for the drained identifier fail closed with StaleCompletion); the record's identifier is queue-minted, so the slot addressing is internal bookkeeping, never untrusted input.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns CompletionEmpty when the ring holds no record; the rejection is transactional.
    // CEP:ASSUMES: The record's identifier was minted by this queue (drain only pops records the retire path wrote).
    // CEP:COST: O(1); one record read, one slot write, two counter updates.
    // CEP:EVIDENCE: drain and staleness tests in tests/block_tests.rs; Kani harnesses proof_completion_validation_fail_closed and proof_timeout_fire_exactness.
    // CEP:SECURITY: The generation advance is the fail-closed boundary: a duplicate device completion replayed after the drain classifies as StaleCompletion, never as a live request.
    pub fn pop_completion(&mut self) -> Result<Completion, BlockError> {
        if self.completion_len == 0 {
            return Err(BlockError::CompletionEmpty);
        }
        let record = self.completions[self.completion_head];
        let slot_index = record.request_id().index() as usize;
        let generation = self.slots[slot_index].generation;
        self.slots[slot_index] = RequestSlot {
            state: SlotState::Free,
            generation: generation.wrapping_add(1),
            request: BlockRequest::empty(),
            sequence: 0,
            status: IoStatus::Success,
        };
        self.completion_head = (self.completion_head + 1) % self.completions.len();
        self.completion_len -= 1;
        Ok(record)
    }

    /// Complete read-only state witness for the transactionality
    /// property (see the [`QueueState`] alias for the field layout).
    // CEP:WHAT: Returns the complete queue state as a read-only witness.
    // CEP:WHY: The transactionality property compares queue state after a failed operation against state before it, field by field and entry by entry; one total read-only witness keeps the property checkable without exposing any mutation (the civ-time pattern).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1) borrow per witness (owned copies are the caller's cost).
    // CEP:EVIDENCE: transactionality assertions across tests/block_tests.rs.
    // CEP:SECURITY: Exposes queue internals to the test boundary only as a read; no request is disclosed that the caller did not submit.
    #[inline]
    pub fn state(&self) -> QueueState<'_> {
        (
            self.next_sequence,
            self.submit_head,
            self.submit_len,
            self.submit,
            self.slots,
            self.completion_head,
            self.completion_len,
            self.completions,
        )
    }
}
