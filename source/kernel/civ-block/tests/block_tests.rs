// CEP:FILE: source/kernel/civ-block/tests/block_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the block I/O layer model: construction and backing validation with the error taxonomy, request geometry rejections with transactionality, FIFO conservation with typed full-ring and empty-ring rejections, slot exhaustion with generation-advancing reuse, forged, stale, and duplicate completion rejection, flush barrier ordering in both directions, deadline-exact timeout boundaries, barrier-gated batch timeout scans, exact merge adjacency with full-ring in-place application and lowest-position determinism, and the device status codec with the kernel-minted status boundary.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.1, 5.3, and 6.4 make conservation, fail-closed completion validation, barrier order, timeout exactness, and exact merge geometry the properties the filesystem layer must see pinned before it trusts the block queue.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked backings, owned snapshots, and display strings, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); the batch-timeout scenario drives three scan passes.
// CEP:EVIDENCE: cargo test -p civ-block output.
// CEP:SECURITY: Scenarios model the threat-model attackers: forged and stale identifiers, duplicate completions, device-claimed kernel statuses, zero-count and overflow geometry, saturated rings, out-of-order barrier completions, and boundary deadlines (threat model TM-1, TM-2).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-block BlockQueue, BlockRequest, merge policy, flush barrier, IoStatus codec, BlockError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded inside the barrier, timeout, and codec scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-block output

//! Adversarial tests for the block I/O layer model.

use civ_block::{
    BlockError, BlockQueue, BlockRequest, Completion, IoStatus, MergeDecision, Opcode, RequestId,
    RequestSlot, SubmitOutcome, SubmitSlot, DEVICE_STATUS_CANCELLED, DEVICE_STATUS_ERROR,
    DEVICE_STATUS_SUCCESS, DEVICE_STATUS_TIMEOUT, MERGE_COUNT_MAX, REQUEST_ID_DOMAIN_LIMIT,
};

const BLOCK_SIZE: u64 = 512;
const SUBMIT_FOUR: usize = 4;
const SLOT_FOUR: usize = 4;
const COMPLETIONS_SHORT: usize = 3;
const RING_TWO: usize = 2;
const RING_THREE: usize = 3;
const POSITION_FRONT: usize = 0;
const LBA_OK: u64 = 100;
const LBA_ALT: u64 = 108;
const LBA_MAX: u64 = u64::MAX;
const LBA_BEFORE: u64 = 6;
const LBA_MID: u64 = 10;
const LBA_UPPER: u64 = 14;
const LBA_GAP: u64 = 15;
const LBA_FAR_AWAY: u64 = 4096;
const COUNT_ONE: u16 = 1;
const COUNT_TWO: u16 = 2;
const COUNT_THREE: u16 = 3;
const COUNT_UPPER: u16 = 2;
const COUNT_PENDING: u16 = 4;
const COUNT_MID: u16 = 4;
const COUNT_FRONT: u16 = 4;
const MERGED_BACK_COUNT: u16 = COUNT_PENDING + COUNT_MID;
const MERGED_FRONT_COUNT: u16 = COUNT_FRONT + COUNT_PENDING;
const DEADLINE_OK: u64 = 100;
const DEADLINE_STEP: u64 = 1;
const DEADLINE_EARLY: u64 = 10;
const DEADLINE_BLOCKED: u64 = 5;
const DEADLINE_LATE: u64 = 30;
const TICK_ELEVEN: u64 = 11;
const TICK_THIRTY_ONE: u64 = 31;
const TICK_THIRTY_TWO: u64 = 32;
const BUFFER_A: u32 = 0x0100_0000;
const BUFFER_SAME: u32 = 0x0100_0001;
const BUFFER_B: u32 = 0x0200_0000;
const SLOT_BEYOND: u32 = 8;
const SLOT_IDLE: u32 = 1;
const STATUS_WORD_ALIEN: u16 = 7;
const ZERO_FIELD: u64 = 0;

/// Owned copy of the complete queue state for transactionality asserts.
// CEP:WHAT: Defines the owned snapshot type of the queue state witness.
// CEP:WHY: The transactionality property compares the full state including generations and ring metadata, so the snapshot owns a copy of every component behind one named type.
// CEP:STATUS: complete
// CEP:FAILURE: none; type alias only.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(total backing) per snapshot value.
// CEP:EVIDENCE: transactionality assertions across the matrix.
type OwnedState = (
    u64,
    usize,
    usize,
    Vec<SubmitSlot>,
    Vec<RequestSlot>,
    usize,
    usize,
    Vec<Completion>,
);

/// Builds a fresh queue over leaked backing stores of the default size.
// CEP:WHAT: Builds a fresh block queue over leaked default-sized backings.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned queue memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run if the test configuration is structurally invalid.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(backing) construction pass per call.
// CEP:EVIDENCE: the whole suite builds.
fn build() -> BlockQueue<'static> {
    build_with(SUBMIT_FOUR, SLOT_FOUR, SLOT_FOUR, BLOCK_SIZE)
        .expect("the default test configuration must be structurally valid")
}

/// Builds a fresh queue over leaked backing stores of given sizes.
// CEP:WHAT: Builds a fresh block queue over leaked caller-sized backings.
// CEP:WHY: Capacity, exhaustion, and undersizing scenarios need queues of deliberately small or skewed geometry; one constructor keeps every scenario's backing leak single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: Returns the constructor's typed rejections (the callers assert them).
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(submit + slots + completions) construction pass per call.
// CEP:EVIDENCE: capacity and validation scenarios across the matrix.
fn build_with(
    submit_len: usize,
    slot_len: usize,
    completion_len: usize,
    block_size: u64,
) -> Result<BlockQueue<'static>, BlockError> {
    let submit: &'static mut [SubmitSlot] =
        Box::leak(vec![SubmitSlot::empty(); submit_len].into_boxed_slice());
    let slots: &'static mut [RequestSlot] =
        Box::leak(vec![RequestSlot::empty(); slot_len].into_boxed_slice());
    let completions: &'static mut [Completion] =
        Box::leak(vec![Completion::empty(); completion_len].into_boxed_slice());
    BlockQueue::new(submit, slots, completions, block_size)
}

/// Copies the queue state witness into an owned snapshot.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The transactionality property must compare state across a mutation; an owned copy holds the before-state while the queue is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: none; total read-only copy.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(total backing) per snapshot.
// CEP:EVIDENCE: transactionality assertions across the matrix.
fn snapshot(queue: &BlockQueue<'_>) -> OwnedState {
    let (next, head, len, submit, slots, chead, clen, completions) = queue.state();
    (
        next,
        head,
        len,
        submit.to_vec(),
        slots.to_vec(),
        chead,
        clen,
        completions.to_vec(),
    )
}

/// Asserts one enqueue is rejected with the typed error and zero mutation.
// CEP:WHAT: Checks one enqueue rejection for exactness and transactionality.
// CEP:WHY: Every fail-closed path must be shown byte-identical in state after the rejection; one helper keeps the check identical across the matrix.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run when the rejection is wrong or mutating.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(total backing) per check (two snapshots).
// CEP:EVIDENCE: the validation and capacity scenarios.
fn rejects(queue: &mut BlockQueue<'_>, request: &BlockRequest, expected: BlockError) {
    let before = snapshot(queue);
    assert_eq!(queue.enqueue(request).unwrap_err(), expected);
    assert_eq!(snapshot(queue), before);
}

/// Asserts one completion is rejected with the typed error and zero mutation.
// CEP:WHAT: Checks one completion rejection for exactness and transactionality.
// CEP:WHY: The TM-1 fail-closed contract (forged, stale, duplicate, status, barrier) must be shown byte-identical in state after every rejection; one helper keeps the check identical across the matrix.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run when the rejection is wrong or mutating.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(total backing) per check (two snapshots).
// CEP:EVIDENCE: the completion, barrier, timeout, and codec scenarios.
fn rejects_completion(queue: &mut BlockQueue<'_>, id: RequestId, word: u16, expected: BlockError) {
    let before = snapshot(queue);
    assert_eq!(queue.complete(id, word).unwrap_err(), expected);
    assert_eq!(snapshot(queue), before);
}

/// Fills a queue's submission ring with requests in order.
// CEP:WHAT: Enqueues every request of a slice in order.
// CEP:WHY: FIFO, capacity, and barrier scenarios need a deterministic filled ring; one filler keeps the enqueue bookkeeping identical.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run when a valid request fails to enqueue.
// CEP:ASSUMES: The requests are valid for the queue's block size.
// CEP:COST: O(requests) enqueues per call.
// CEP:EVIDENCE: the FIFO, capacity, barrier, and timeout scenarios.
fn fill(queue: &mut BlockQueue<'_>, requests: &[BlockRequest]) {
    let mut order = 0;
    while order < requests.len() {
        assert!(queue.enqueue(&requests[order]).is_ok());
        order += 1;
    }
}

/// Pops a queue's ring to empty, asserting FIFO order and field equality.
// CEP:WHAT: Drains the submission ring while asserting order and identity.
// CEP:WHY: The FIFO conservation property needs the pop side checked per element with the minted identifiers collected for distinctness assertions.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run when a pop fails or breaks order or fields.
// CEP:ASSUMES: The ring holds exactly the requests in order.
// CEP:COST: O(requests) pops per call.
// CEP:EVIDENCE: the FIFO and barrier scenarios.
fn drain_fifo(queue: &mut BlockQueue<'_>, requests: &[BlockRequest], ids: &mut [RequestId]) {
    let mut order = 0;
    while order < requests.len() {
        let (id, popped) = queue.pop_front().expect("the FIFO front must pop");
        assert_eq!(popped, requests[order]);
        ids[order] = id;
        order += 1;
    }
}

#[test]
// CEP:WHAT: Rejects structurally invalid backing stores and a zero block size with the typed constructor errors, pins the empty-queue contract (zero counters, typed CompletionEmpty), and pins the constructor error arms' display strings.
// CEP:WHY: Fail-closed construction and the empty-witness contract are the properties every caller depends on first; the display strings keep the fixed diagnostics from drifting (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_new_rejects_invalid_backing_and_block_size.
fn test_new_rejects_invalid_backing_and_block_size() {
    assert_eq!(
        build_with(ZERO_FIELD as usize, SLOT_FOUR, SLOT_FOUR, BLOCK_SIZE).unwrap_err(),
        BlockError::RingTooSmall
    );
    assert_eq!(
        build_with(SUBMIT_FOUR, ZERO_FIELD as usize, SLOT_FOUR, BLOCK_SIZE).unwrap_err(),
        BlockError::RingTooSmall
    );
    assert_eq!(
        build_with(SUBMIT_FOUR, SLOT_FOUR, COMPLETIONS_SHORT, BLOCK_SIZE).unwrap_err(),
        BlockError::RingTooSmall
    );
    assert_eq!(
        build_with(SUBMIT_FOUR, SLOT_FOUR, SLOT_FOUR, ZERO_FIELD).unwrap_err(),
        BlockError::InvalidArgument
    );
    let mut queue = build();
    assert!(
        queue.pending_len() == 0
            && queue.completions_len() == 0
            && queue.next_sequence() == 0
            && queue.inflight_count() == 0
    );
    assert_eq!(
        queue.pop_completion().unwrap_err(),
        BlockError::CompletionEmpty
    );
    assert_eq!(
        BlockError::RingTooSmall.to_string(),
        "backing store is empty or undersized for the slot count"
    );
    assert_eq!(
        BlockError::InvalidArgument.to_string(),
        "invalid argument for the block model"
    );
    assert_eq!(
        BlockError::CompletionEmpty.to_string(),
        "completion ring has no record"
    );
}

#[test]
// CEP:WHAT: Rejects zero-count data requests, data-carrying flushes, buffer-carrying flushes, address overflow, and byte-length overflow, each transactionally (byte-identical state), and pins the geometry error arms' display strings.
// CEP:WHY: design.md 5.3 makes every request field untrusted; the geometry rejections must be typed, ordered, and mutation-free before the filesystem layer can submit caller-shaped requests (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_enqueue_rejects_invalid_requests.
fn test_enqueue_rejects_invalid_requests() {
    let mut queue = build();
    rejects(
        &mut queue,
        &BlockRequest::new(Opcode::Read, LBA_OK, 0, BUFFER_A, DEADLINE_OK),
        BlockError::InvalidCount,
    );
    rejects(
        &mut queue,
        &BlockRequest::new(Opcode::Flush, LBA_OK, COUNT_TWO, 0, DEADLINE_OK),
        BlockError::InvalidFlush,
    );
    rejects(
        &mut queue,
        &BlockRequest::new(Opcode::Flush, 0, 0, BUFFER_A, DEADLINE_OK),
        BlockError::InvalidFlush,
    );
    rejects(
        &mut queue,
        &BlockRequest::new(Opcode::Write, LBA_MAX, COUNT_TWO, BUFFER_A, DEADLINE_OK),
        BlockError::AddressOverflow,
    );
    let mut huge =
        build_with(SUBMIT_FOUR, SLOT_FOUR, SLOT_FOUR, LBA_MAX).expect("a huge block size is legal");
    rejects(
        &mut huge,
        &BlockRequest::new(Opcode::Read, LBA_OK, COUNT_TWO, BUFFER_A, DEADLINE_OK),
        BlockError::ByteOverflow,
    );
    assert_eq!(
        BlockError::InvalidCount.to_string(),
        "read or write request has a zero block count"
    );
    assert_eq!(
        BlockError::InvalidFlush.to_string(),
        "flush request carries a block count or buffer"
    );
    assert_eq!(
        BlockError::AddressOverflow.to_string(),
        "logical block address plus count overflows"
    );
}

#[test]
// CEP:ID: CS-d134
// CEP:WHAT: Pins FIFO conservation (three enqueued requests pop in order with identical fields and pairwise-distinct identifiers), the transactional QueueFull rejection on a full ring, and the transactional SubmissionEmpty rejection on a drained ring.
// CEP:WHY: design.md 6.1 submission queues: the dispatch order is the order the filesystem layer submitted, capacity rejections mutate nothing, and every dispatched request carries a fresh identifier (the mint the completions validate against).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_fifo_order_and_queue_full_transactional.
fn test_fifo_order_and_queue_full_transactional() {
    let mut queue =
        build_with(RING_THREE, RING_THREE, RING_THREE, BLOCK_SIZE).expect("the geometry is legal");
    let requests = [
        BlockRequest::new(Opcode::Read, LBA_OK, COUNT_TWO, BUFFER_A, DEADLINE_OK),
        BlockRequest::new(
            Opcode::Write,
            LBA_ALT,
            COUNT_THREE,
            BUFFER_B,
            DEADLINE_OK + u64::from(COUNT_TWO),
        ),
        BlockRequest::new(
            Opcode::Read,
            LBA_FAR_AWAY,
            COUNT_ONE,
            BUFFER_A,
            DEADLINE_LATE,
        ),
    ];
    let mut ids = [RequestId::from_raw(0); RING_THREE];
    fill(&mut queue, &requests);
    rejects(&mut queue, &requests[POSITION_FRONT], BlockError::QueueFull);
    drain_fifo(&mut queue, &requests, &mut ids);
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
    let before = snapshot(&queue);
    assert_eq!(queue.pop_front().unwrap_err(), BlockError::SubmissionEmpty);
    assert_eq!(snapshot(&queue), before);
    assert_eq!(
        BlockError::QueueFull.to_string(),
        "submission ring has no free entry"
    );
}

#[test]
// CEP:ID: CS-d135
// CEP:WHAT: Pins the transactional OutstandingFull rejection when every request slot is live, then the slot lifecycle through cancellation: the drained slot serves the next dispatch, the reused slot mints a distinct identifier at the same index (the generation advance), and the pop order keeps FIFO.
// CEP:WHY: design.md 6.1 outstanding set and error recovery: the command depth bound is a typed failure, and slot reuse must never resurrect a retired identifier (the ABA discipline behind the completion validator).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_pop_front_outstanding_full_and_slot_reuse.
fn test_pop_front_outstanding_full_and_slot_reuse() {
    let mut queue = build_with(RING_TWO, POSITION_FRONT + 1, POSITION_FRONT + 1, BLOCK_SIZE)
        .expect("a one-slot queue is legal");
    let requests = [
        BlockRequest::new(Opcode::Read, LBA_OK, COUNT_ONE, BUFFER_A, DEADLINE_OK),
        BlockRequest::new(Opcode::Read, LBA_ALT, COUNT_ONE, BUFFER_A, DEADLINE_OK),
    ];
    fill(&mut queue, &requests);
    let (first_id, first) = queue.pop_front().expect("the first request must dispatch");
    let before = snapshot(&queue);
    assert_eq!(queue.pop_front().unwrap_err(), BlockError::OutstandingFull);
    assert_eq!(snapshot(&queue), before);
    let cancelled = queue
        .cancel(first_id)
        .expect("the live identifier must cancel");
    assert!(
        cancelled.status() == IoStatus::Cancelled
            && cancelled.request_id() == first_id
            && first == requests[POSITION_FRONT]
    );
    assert_eq!(
        queue
            .pop_completion()
            .expect("the cancellation record must drain")
            .status(),
        IoStatus::Cancelled
    );
    let (second_id, second) = queue
        .pop_front()
        .expect("the drained slot must serve the next dispatch");
    assert!(
        second == requests[POSITION_FRONT + 1]
            && second_id.index() == first_id.index()
            && second_id != first_id
    );
}

#[test]
// CEP:ID: CS-d136
// CEP:WHAT: Pins the completion validator's fail-closed classification and lifecycle: malformed and out-of-range identifiers are Unknown, a free slot is Stale, the live identifier retires exactly its request, the undrained duplicate is Duplicate, and the drained identifier is Stale forever after, every rejection transactional.
// CEP:WHY: design.md 5.3 device input untrusted and threat model TM-1: a malicious device's forged, stale, and double completions must retire nothing and mutate nothing, while valid completions retire exactly the right request.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_completion_rejects_forged_stale_duplicate.
fn test_completion_rejects_forged_stale_duplicate() {
    let mut queue = build();
    let request = BlockRequest::new(Opcode::Write, LBA_OK, COUNT_TWO, BUFFER_A, DEADLINE_OK);
    fill(&mut queue, &[request]);
    let (id, _) = queue.pop_front().expect("the request must dispatch");
    rejects_completion(
        &mut queue,
        RequestId::from_raw(REQUEST_ID_DOMAIN_LIMIT),
        DEVICE_STATUS_SUCCESS,
        BlockError::UnknownCompletion,
    );
    rejects_completion(
        &mut queue,
        RequestId::pack(SLOT_BEYOND, 0),
        DEVICE_STATUS_ERROR,
        BlockError::UnknownCompletion,
    );
    rejects_completion(
        &mut queue,
        RequestId::pack(SLOT_IDLE, 0),
        DEVICE_STATUS_SUCCESS,
        BlockError::StaleCompletion,
    );
    let record = queue
        .complete(id, DEVICE_STATUS_SUCCESS)
        .expect("the live identifier must complete");
    assert!(
        record.request_id() == id
            && record.status() == IoStatus::Success
            && record.opcode() == Opcode::Write
            && record.lba() == LBA_OK
            && record.count() == COUNT_TWO
            && record.buffer_id() == BUFFER_A
    );
    rejects_completion(
        &mut queue,
        id,
        DEVICE_STATUS_SUCCESS,
        BlockError::DuplicateCompletion,
    );
    assert_eq!(
        queue
            .pop_completion()
            .expect("the record must drain")
            .request_id(),
        id
    );
    rejects_completion(
        &mut queue,
        id,
        DEVICE_STATUS_SUCCESS,
        BlockError::StaleCompletion,
    );
}

#[test]
// CEP:ID: CS-d137
// CEP:WHAT: Pins the flush barrier in both directions: completing the post-flush write while the flush is in flight is refused transactionally, completing the flush before its earlier writes is refused transactionally, the flush completes exactly after both earlier writes, and the post-flush write completes afterwards.
// CEP:WHY: design.md 6.1 flush manager: the ordering law (earlier requests complete before the flush, later requests never before it) is the durability contract the storage-security layer builds on (design.md 6.4), and a malicious device must not reorder it (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_flush_barrier_rejects_out_of_order_completion.
fn test_flush_barrier_rejects_out_of_order_completion() {
    let mut queue = build();
    let requests = [
        BlockRequest::new(Opcode::Write, LBA_OK, COUNT_ONE, BUFFER_A, DEADLINE_OK),
        BlockRequest::new(Opcode::Write, LBA_ALT, COUNT_ONE, BUFFER_SAME, DEADLINE_OK),
        BlockRequest::new(Opcode::Flush, 0, 0, 0, DEADLINE_LATE),
        BlockRequest::new(
            Opcode::Write,
            LBA_FAR_AWAY,
            COUNT_ONE,
            BUFFER_B,
            DEADLINE_OK,
        ),
    ];
    let mut ids = [RequestId::from_raw(0); SLOT_FOUR];
    fill(&mut queue, &requests);
    drain_fifo(&mut queue, &requests, &mut ids);
    rejects_completion(
        &mut queue,
        ids[RING_THREE],
        DEVICE_STATUS_SUCCESS,
        BlockError::BarrierViolation,
    );
    rejects_completion(
        &mut queue,
        ids[RING_TWO],
        DEVICE_STATUS_SUCCESS,
        BlockError::BarrierViolation,
    );
    assert!(
        queue
            .complete(ids[POSITION_FRONT], DEVICE_STATUS_SUCCESS)
            .is_ok()
            && queue
                .complete(ids[POSITION_FRONT + 1], DEVICE_STATUS_SUCCESS)
                .is_ok()
    );
    let record = queue
        .complete(ids[RING_TWO], DEVICE_STATUS_SUCCESS)
        .expect("the flush must complete after its earlier requests");
    assert!(
        record.request_id() == ids[RING_TWO]
            && record.opcode() == Opcode::Flush
            && queue.completions_len() == RING_THREE
    );
    assert!(queue
        .complete(ids[RING_THREE], DEVICE_STATUS_SUCCESS)
        .is_ok());
    assert_eq!(
        BlockError::BarrierViolation.to_string(),
        "flush ordering barrier refuses this completion"
    );
}

#[test]
// CEP:ID: CS-d138
// CEP:WHAT: Pins the timeout boundary exactly: expiring at the deadline tick is the typed DeadlineNotReached rejection with zero mutation, the scan at the same tick fires nothing, one tick past the deadline the request fires with the kernel-minted Timeout status, the scan never fires it twice, and the identifier fails closed as a duplicate afterwards.
// CEP:WHY: design.md 6.1 device timeout manager: the boundary is strict (fires iff deadline < now) and a timed-out request is retired exactly once with its identifier failing closed like any completion.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_timeout_boundary_exact_and_fail_closed.
fn test_timeout_boundary_exact_and_fail_closed() {
    let mut queue = build();
    let request = BlockRequest::new(Opcode::Read, LBA_OK, COUNT_ONE, BUFFER_A, DEADLINE_EARLY);
    fill(&mut queue, &[request]);
    let (id, _) = queue.pop_front().expect("the request must dispatch");
    let before = snapshot(&queue);
    assert_eq!(
        queue.expire_request(id, DEADLINE_EARLY).unwrap_err(),
        BlockError::DeadlineNotReached
    );
    assert_eq!(queue.scan_timeouts(DEADLINE_EARLY), 0);
    assert_eq!(snapshot(&queue), before);
    let record = queue
        .expire_request(id, DEADLINE_EARLY + DEADLINE_STEP)
        .expect("the deadline must fire one tick past");
    assert!(
        record.status() == IoStatus::Timeout
            && record.request_id() == id
            && queue.scan_timeouts(DEADLINE_LATE) == 0
    );
    rejects_completion(
        &mut queue,
        id,
        DEVICE_STATUS_SUCCESS,
        BlockError::DuplicateCompletion,
    );
    assert_eq!(
        BlockError::DeadlineNotReached.to_string(),
        "request deadline is not before the clock"
    );
}

#[test]
// CEP:ID: CS-d139
// CEP:WHAT: Pins the barrier-gated batch timeout scan: an expired pre-flush write fires while the expired post-flush write is left in flight behind the in-flight flush, a later scan fires the flush (its earlier write has completed) which unblocks the post-flush write in the same pass, three timeout records drain, and a further scan fires nothing.
// CEP:WHY: design.md 6.1 device timeout manager plus flush manager: the timeout path must respect barrier order (a wedged device cannot leverage timeouts to reorder durable writes) while still draining the outstanding set by bounded repetition.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; three scan passes.
// CEP:EVIDENCE: cargo test -p civ-block test_scan_timeouts_barrier_gated_batch.
fn test_scan_timeouts_barrier_gated_batch() {
    let mut queue = build();
    let requests = [
        BlockRequest::new(Opcode::Write, LBA_OK, COUNT_ONE, BUFFER_A, DEADLINE_EARLY),
        BlockRequest::new(Opcode::Flush, 0, 0, 0, DEADLINE_LATE),
        BlockRequest::new(
            Opcode::Write,
            LBA_ALT,
            COUNT_ONE,
            BUFFER_A,
            DEADLINE_BLOCKED,
        ),
    ];
    let mut ids = [RequestId::from_raw(0); RING_THREE];
    fill(&mut queue, &requests);
    drain_fifo(&mut queue, &requests, &mut ids);
    assert_eq!(queue.scan_timeouts(TICK_ELEVEN), POSITION_FRONT + 1);
    assert!(queue.inflight_count() == RING_TWO && queue.completions_len() == POSITION_FRONT + 1);
    assert_eq!(queue.scan_timeouts(TICK_THIRTY_ONE), RING_TWO);
    assert!(queue.inflight_count() == 0 && queue.completions_len() == RING_THREE);
    assert!(
        queue.pop_completion().unwrap().status() == IoStatus::Timeout
            && queue.pop_completion().unwrap().status() == IoStatus::Timeout
            && queue.pop_completion().unwrap().status() == IoStatus::Timeout
    );
    assert_eq!(queue.scan_timeouts(TICK_THIRTY_TWO), 0);
}

#[test]
// CEP:ID: CS-d140
// CEP:WHAT: Pins the merge policy's exact conditions and application: the candidate adjacent to both pending neighbors merges with the lowest position (the back of the front neighbor) with exact geometry, the gap, foreign-opcode, foreign-class, flush, and capacity-overflow candidates do not merge, the front-adjacent candidate merges with the front geometry, and the merged submission succeeds on a full ring in place without reordering.
// CEP:WHY: design.md 6.1 request merger and I/O scheduler: coalescing must be exactly the adjacency relation, deterministic at the lowest position, geometry-exact, and reorder-free, including when the ring has no free entry (a mergeable candidate never needs one).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_merge_adjacency_exact_conditions.
fn test_merge_adjacency_exact_conditions() {
    let mut queue =
        build_with(RING_THREE, RING_THREE, RING_THREE, BLOCK_SIZE).expect("the geometry is legal");
    let lower = BlockRequest::new(
        Opcode::Write,
        LBA_BEFORE,
        COUNT_PENDING,
        BUFFER_A,
        DEADLINE_OK,
    );
    let upper = BlockRequest::new(
        Opcode::Write,
        LBA_UPPER,
        COUNT_UPPER,
        BUFFER_SAME,
        DEADLINE_OK,
    );
    let filler = BlockRequest::new(Opcode::Read, LBA_FAR_AWAY, COUNT_ONE, BUFFER_B, DEADLINE_OK);
    fill(&mut queue, &[lower, upper, filler]);
    let candidate = BlockRequest::new(Opcode::Write, LBA_MID, COUNT_MID, BUFFER_A, DEADLINE_OK);
    assert_eq!(
        queue.merge_decision(&candidate),
        MergeDecision::MergeBack {
            position: POSITION_FRONT,
            lba: LBA_BEFORE,
            count: MERGED_BACK_COUNT,
        }
    );
    assert!(
        queue.merge_decision(&BlockRequest::new(
            Opcode::Write,
            LBA_GAP,
            COUNT_MID,
            BUFFER_A,
            DEADLINE_OK
        )) == MergeDecision::NoMerge
            && queue.merge_decision(&BlockRequest::new(
                Opcode::Read,
                LBA_MID,
                COUNT_MID,
                BUFFER_A,
                DEADLINE_OK
            )) == MergeDecision::NoMerge
            && queue.merge_decision(&BlockRequest::new(
                Opcode::Write,
                LBA_MID,
                COUNT_MID,
                BUFFER_B,
                DEADLINE_OK
            )) == MergeDecision::NoMerge
            && queue.merge_decision(&BlockRequest::new(Opcode::Flush, 0, 0, 0, DEADLINE_OK))
                == MergeDecision::NoMerge
            && queue.merge_decision(&BlockRequest::new(
                Opcode::Write,
                LBA_MID,
                MERGE_COUNT_MAX,
                BUFFER_A,
                DEADLINE_OK
            )) == MergeDecision::NoMerge
    );
    assert_eq!(
        queue.merge_decision(&BlockRequest::new(
            Opcode::Write,
            LBA_BEFORE - u64::from(COUNT_FRONT),
            COUNT_FRONT,
            BUFFER_A,
            DEADLINE_OK
        )),
        MergeDecision::MergeFront {
            position: POSITION_FRONT,
            lba: LBA_BEFORE - u64::from(COUNT_FRONT),
            count: MERGED_FRONT_COUNT,
        }
    );
    let outcome = queue
        .submit(&candidate)
        .expect("a mergeable candidate must merge into the full ring");
    assert!(
        outcome
            == SubmitOutcome::Merged {
                position: POSITION_FRONT,
                lba: LBA_BEFORE,
                count: MERGED_BACK_COUNT,
            }
            && queue.pending_len() == RING_THREE
            && queue
                .pending_at(POSITION_FRONT)
                .map(|grown| grown.count() == MERGED_BACK_COUNT)
                == Some(true)
    );
}

#[test]
// CEP:ID: CS-d141
// CEP:WHAT: Pins the device status codec (the two device-reportable words decode, the kernel-minted Timeout and Cancelled words and alien words fail closed with InvalidStatus), the completion-path status-first order (a device claiming the timeout status is rejected before any identifier validation), the DeviceError retirement, and the remaining error arms' display strings.
// CEP:WHY: design.md 5.3 device input untrusted and threat model TM-1: a malicious device must not be able to forge the kernel's own failure statuses or slip undefined words past the codec, and the check order must be deterministic.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the middle scenario embeds a full happy-path retirement.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-block test_status_codec_rejects_kernel_statuses.
fn test_status_codec_rejects_kernel_statuses() {
    let mut queue = build();
    assert!(
        IoStatus::from_device_word(DEVICE_STATUS_SUCCESS) == Ok(IoStatus::Success)
            && IoStatus::from_device_word(DEVICE_STATUS_ERROR) == Ok(IoStatus::DeviceError)
    );
    assert!(
        IoStatus::from_device_word(DEVICE_STATUS_TIMEOUT) == Err(BlockError::InvalidStatus)
            && IoStatus::from_device_word(DEVICE_STATUS_CANCELLED)
                == Err(BlockError::InvalidStatus)
            && IoStatus::from_device_word(STATUS_WORD_ALIEN) == Err(BlockError::InvalidStatus)
    );
    let request = BlockRequest::new(Opcode::Read, LBA_OK, COUNT_ONE, BUFFER_A, DEADLINE_OK);
    fill(&mut queue, &[request]);
    let (id, _) = queue.pop_front().expect("the request must dispatch");
    rejects_completion(
        &mut queue,
        id,
        DEVICE_STATUS_TIMEOUT,
        BlockError::InvalidStatus,
    );
    let record = queue
        .complete(id, DEVICE_STATUS_ERROR)
        .expect("the decodable device error must retire the request");
    assert!(record.status() == IoStatus::DeviceError && !record.status().is_kernel_minted());
    let texts = [
        BlockError::SubmissionEmpty.to_string(),
        BlockError::OutstandingFull.to_string(),
        BlockError::UnknownCompletion.to_string(),
        BlockError::StaleCompletion.to_string(),
        BlockError::DuplicateCompletion.to_string(),
        BlockError::InvalidStatus.to_string(),
        BlockError::ByteOverflow.to_string(),
    ];
    let expected = [
        "submission ring has no pending request",
        "request slot array has no free slot",
        "completion identifier does not address this queue",
        "completion identifier is not a live request",
        "request already completed and awaits draining",
        "device completion status word is not decodable",
        "block count times block size overflows",
    ];
    assert_eq!(texts, expected);
}
