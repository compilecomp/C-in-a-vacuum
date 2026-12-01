// CEP:FILE: source/kernel/civ-intr/src/deferred.rs
// CEP:WHAT: The bounded deferred-work ring over a caller-provided backing: FIFO enqueue with capacity refusal, FIFO drain bounded by the caller's sink, occupancy queries, and the deferred work item (line identifier plus opaque work token).
// CEP:WHY: design.md 3.6 requires deferred interrupt work (bottom halves) with bounded, explicit behavior; a fixed-capacity ring over caller memory makes the exhaustion a typed, transactional refusal instead of a silent drop or an unbounded queue.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Enqueue at capacity returns IntrError::DeferredFull and writes nothing; drain is total; construction refuses zero-length backing; no allocation, no I/O, no real bottom-half execution.
// CEP:ASSUMES: The ring is single-owner for its lifetime (enforced by the mutable borrow); the backing length is the capacity and is fixed; ring indices are usize with modulo reduction against the fixed capacity, and a capacity is bounded by memory to at most isize::MAX bytes, so head + len cannot overflow usize; drained items are handed to the caller, which re-resolves the carried line identifiers (a stale item after unregister fails closed at that resolution).
// CEP:COST: enqueue O(1); drain O(items taken); len, is_empty, is_full O(1); all allocation-free.
// CEP:EVIDENCE: unit test test_deferred_work_ring in source/kernel/civ-intr/tests/intr_tests.rs; Kani harness proof_deferred_drain_fifo in src/proofs.rs.
// CEP:SECURITY: Deferred items carry untrusted identifiers that fail closed at resolution; the capacity refusal is loud (standards 66.1 analog).

//! The deferred work ring (design.md 3.6).
//!
//! One [`DeferredItem`] is the record that a deferred (bottom-half)
//! event happened on one line: the line identifier plus an opaque work
//! token supplied by the raiser. The ring is a bounded FIFO over a
//! caller-provided backing store; the owning table enqueues on raises
//! against lines with the deferred flag set and the caller drains the
//! ring at its own dispatch point.

use crate::error::IntrError;
use crate::table::LineId;

/// The raw value of an empty item's identifier.
const RAW_EMPTY: u64 = 0;

/// The work token of an empty item.
const WORK_EMPTY: u64 = 0;

/// One deferred work item: the line it was raised on and the opaque work token.
// CEP:WHAT: The deferred work record: line identifier plus opaque work token.
// CEP:WHY: design.md 3.6 deferred interrupt work is identified by source and payload; the identifier lets the drain consumer re-resolve the line (fail closed if it was unregistered) and the token names the work without holding a closure (no allocation, no type erasure).
// CEP:STATUS: complete
// CEP:FAILURE: none; inert copied data.
// CEP:ASSUMES: The work token is an opaque u64 chosen by the raiser; the identifier is untrusted at drain time.
// CEP:COST: O(1) copy; Copy-sized.
// CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
// CEP:SECURITY: A stale carried identifier fails closed at resolution; no payload interpretation exists in the model.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeferredItem {
    /// The line the work was raised on.
    pub line: LineId,
    /// The opaque work token supplied by the raiser.
    pub work: u64,
}

impl DeferredItem {
    /// An empty item for backing-store initialization.
    // CEP:WHAT: Produces the zero item for backing-store initialization.
    // CEP:WHY: Caller-provided ring memory needs one inert initializer so no stale payload can surface through a slot the ring never wrote.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total construction.
    // CEP:ASSUMES: Empty items are never returned: drain only hands out slots the ring wrote.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
    // CEP:SECURITY: The zero identifier of an empty item fails closed if ever resolved.
    pub fn empty() -> Self {
        Self {
            line: LineId::from_raw(RAW_EMPTY),
            work: WORK_EMPTY,
        }
    }
}

/// The bounded FIFO ring of deferred work items.
// CEP:WHAT: The deferred ring state: backing borrow, head index, and occupancy.
// CEP:WHY: design.md 3.6 deferred interrupt work needs a bounded queue; a ring over caller memory with O(1) enqueue and drain is the allocation-free bounded shape.
// CEP:STATUS: complete
// CEP:FAILURE: Construction refuses zero-length backing; enqueue at capacity refuses with DeferredFull and writes nothing; drain is total.
// CEP:ASSUMES: Single-owner access (mutable borrow); capacity fixed for the ring's lifetime.
// CEP:COST: enqueue O(1); drain O(items taken); all allocation-free.
// CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
// CEP:SECURITY: Exhaustion is a typed error, not a silent drop.
#[derive(Debug)]
pub struct DeferredQueue<'a> {
    /// The ring slots.
    pub(crate) slots: &'a mut [DeferredItem],
    /// The index of the oldest item.
    pub(crate) head: usize,
    /// The number of live items.
    pub(crate) len: usize,
}

impl<'a> DeferredQueue<'a> {
    /// Validates the backing and builds an empty ring.
    ///
    /// Zero-length backing is refused with [`IntrError::InvalidArgument`]:
    /// a ring with no capacity would turn every deferred raise into a
    /// silent drop.
    // CEP:WHAT: Constructs the ring, refusing zero-length backing.
    // CEP:WHY: The table composes this constructor, so the one validation gate covers both; an empty ring is structurally useless and fails closed here rather than at every enqueue.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for zero-length backing; no ring exists on error.
    // CEP:ASSUMES: The caller owns the backing exclusively for the ring's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring.
    // CEP:SECURITY: Backing structure is validated before any ring state exists.
    pub fn new(backing: &'a mut [DeferredItem]) -> Result<Self, IntrError> {
        if backing.is_empty() {
            return Err(IntrError::InvalidArgument);
        }
        Ok(Self {
            slots: backing,
            head: 0,
            len: 0,
        })
    }

    /// The number of live items.
    // CEP:WHAT: Reports the ring occupancy.
    // CEP:WHY: The exhaustion contract and the drain bounds are stated against the occupancy; the len/is_empty pair satisfies the accessor convention.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The counter is maintained by enqueue and drain only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring.
    // CEP:SECURITY: Leaks the occupancy count only.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no item is queued.
    // CEP:WHAT: Reports the empty state.
    // CEP:WHY: The is_empty companion of len.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring.
    // CEP:SECURITY: Leaks the empty state only.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True when the ring is at capacity.
    // CEP:WHAT: Reports the full state.
    // CEP:WHY: The raise path's transactional pre-check and the exhaustion contract are stated against this predicate; exposing it keeps the ring's capacity semantics inspectable without mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The capacity is the fixed backing length.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
    // CEP:SECURITY: Leaks the full state only.
    pub fn is_full(&self) -> bool {
        self.len == self.slots.len()
    }

    /// Appends one item at the ring tail, FIFO.
    ///
    /// At capacity the enqueue is refused with
    /// [`IntrError::DeferredFull`] and nothing is written: the raise path
    /// uses this refusal to keep the whole event transactional.
    // CEP:ID: CS-a99
    // CEP:WHAT: Enqueues one item at the tail, refusing at capacity with no state change.
    // CEP:WHY: design.md 3.6 deferred interrupt work must be bounded; the refusal is the loud exhaustion (standards 66.1 analog) and its transactionality is what lets the owning raise path guarantee that a failed enqueue leaves the event accounting untouched.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns DeferredFull exactly when the occupancy equals the capacity; no slot is written on that path.
    // CEP:ASSUMES: head < capacity and len <= capacity hold at every call (maintained by enqueue and drain); the modulo divisor is the nonzero fixed capacity.
    // CEP:COST: O(1); one check, one modulo, one slot write, one increment.
    // CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
    // CEP:SECURITY: The item is copied as-is; its identifiers fail closed at the consumer's resolution.
    pub fn enqueue(&mut self, item: DeferredItem) -> Result<(), IntrError> {
        if self.len == self.slots.len() {
            return Err(IntrError::DeferredFull);
        }
        let capacity = self.slots.len();
        let tail = (self.head + self.len) % capacity;
        self.slots[tail] = item;
        self.len += 1;
        Ok(())
    }

    /// Drains up to the sink's capacity of items, FIFO, and returns the count taken.
    ///
    /// The drain is partial by design: the caller bounds its own work
    /// batch with the sink length, and the remaining items stay queued in
    /// order.
    // CEP:ID: CS-a100
    // CEP:WHAT: Copies the oldest items out in enqueue order into the caller's sink, advances the head, and returns the count.
    // CEP:WHY: design.md 3.6 deferred interrupt work is dispatched in bounded batches; the sink-bounded drain is the allocation-free way to hand the caller exactly the items it asked for while the un-drained tail keeps its order.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total. The taken count is at most the sink length and at most the occupancy, so the head advance and the decrement are guarded.
    // CEP:ASSUMES: head < capacity and len <= capacity hold at every call; the modulo divisor is the nonzero fixed capacity.
    // CEP:COST: O(items taken); one copy per item plus O(1) bookkeeping.
    // CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
    // CEP:SECURITY: Drained items leave the ring exactly once; a drained item cannot be delivered twice.
    pub fn drain(&mut self, sink: &mut [DeferredItem]) -> usize {
        let mut taken = 0;
        while taken < self.len && taken < sink.len() {
            let index = (self.head + taken) % self.slots.len();
            sink[taken] = self.slots[index];
            taken += 1;
        }
        self.head = (self.head + taken) % self.slots.len();
        self.len -= taken;
        taken
    }
}
