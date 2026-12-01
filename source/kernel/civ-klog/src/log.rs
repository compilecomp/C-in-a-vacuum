// CEP:FILE: source/kernel/civ-klog/src/log.rs
// CEP:WHAT: The bounded kernel log ring over caller-provided LogRecord backing: monotonic fail-closed sequence assignment, the OverflowPolicy decision (EvictOldest with a saturating eviction counter, or FailClosed with a typed error), FIFO drain, and the sequence-restoration constructor.
// CEP:WHY: design.md 3.1 kernel logging requires bounded, allocation-free diagnostics; the ring is the evidence store that makes post-mortem debugging possible, and the eviction policy (newest evidence wins) is the documented decision that keeps the freshest evidence under memory pressure (design.md 17.2 recovery components depend on exactly this store).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new_with_sequence returns KlogError::InvalidArgument for an empty backing; log returns KlogError::RingFull under FailClosed at capacity and KlogError::SequenceOverflow at the u64 sequence ceiling, both with byte-identical state; pop_oldest returns None on the empty ring; no path panics (all ring arithmetic is modulo the validated nonzero capacity).
// CEP:ASSUMES: Single-owner discipline (one CPU or one serialized logger at a time; the cross-CPU locking and interrupt masking are the port's scope, ticket CEP-119); the backing length is validated once at construction; timestamp tokens arrive as arguments (the crate holds no time source); sequence values are opaque to this crate beyond monotonicity.
// CEP:COST: log, pop_oldest, and drain are O(1) (one modulo, one store or load, O(1) counter arithmetic, no scans); construction is O(capacity) for the clearing pass; the drop counter saturates instead of wrapping.
// CEP:EVIDENCE: eviction, fail-closed, sequence, and FIFO assertions in tests/klog_ring_rate_tests.rs; Kani harness CS-b48 proves sequence monotonicity, the length bound, and FIFO drain order over bounded symbolic operation sequences.
// CEP:SECURITY: The ring never discloses backing contents that were not written by log (only live entries are readable, pinned by CS-b48); sequence numbers cannot be forged by callers (assigned internally, monotonic, fail-closed at the ceiling, never wrapped).

//! Bounded ring of log records over caller-provided backing.

use crate::error::KlogError;
use crate::record::{LogFacility, LogLevel, LogRecord};

/// The smallest legal ring capacity: one slot.
pub const MIN_RING_CAPACITY: usize = 1;

/// The sequence assigned to the first record of a fresh log.
pub const FIRST_SEQUENCE: u64 = 0;

/// What `log` does when the ring is full.
///
/// The default policy decision: `EvictOldest`. Post-mortem debugging
/// (design.md 17.2) values the newest evidence highest, because the
/// records closest to the failure carry the state that explains it; the
/// saturating eviction counter keeps the loss visible instead of silent.
/// `FailClosed` is the alternative for callers whose contract cannot
/// tolerate loss (they receive a typed error and decide).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum OverflowPolicy {
    /// Drop the oldest record and store the new one; count the eviction.
    EvictOldest,
    /// Refuse the new record with KlogError::RingFull; state unchanged.
    FailClosed,
}

/// The bounded kernel log ring.
///
/// A FIFO ring of at most `capacity` records over a borrowed slice. The
/// oldest live record sits at `head`; new records land at
/// `(head + len) mod capacity`. The sequence counter is internal: it
/// starts at `FIRST_SEQUENCE` (or the restored value), increments by one
/// on every successful log, never wraps, and refuses at `u64::MAX`.
// CEP:WHAT: The KernelLog structure: borrowed backing, head and length ring metadata, the internal monotonic sequence, the saturating eviction counter, and the overflow policy.
// CEP:WHY: design.md 3.1 kernel logging over bounded state; caller-provided backing (standards 25.5) keeps the crate allocation-free, and the internal sequence is what makes record order trustworthy after the fact.
// CEP:STATUS: complete
// CEP:FAILURE: The structure itself fails only through the typed errors of its methods; construction validates the backing.
// CEP:ASSUMES: Single-owner discipline enforced by the mutable borrow; capacity is backing.len() and is nonzero after validation; the eviction counter saturates rather than wraps (u64 ceiling is 2^64 evictions, unreachable).
// CEP:COST: O(1) per operation; state is 2 usize indices, 1 u64 sequence, 1 u64 drop counter, plus the borrowed slice.
// CEP:EVIDENCE: Kani harness CS-b48 (length bound, FIFO, monotonic sequence); tests CS-c103, CS-c104, CS-c105.
// CEP:SECURITY: Fields are crate-visible only for the proof harnesses and the state witness; no field is public, so ring metadata and the sequence counter cannot be forged outside the crate.
#[derive(Debug)]
pub struct KernelLog<'a> {
    /// Crate-visible for the Kani harnesses and the state witness.
    pub(crate) slots: &'a mut [LogRecord],
    /// Index of the oldest live record.
    pub(crate) head: usize,
    /// Number of live records (never exceeds the backing length).
    pub(crate) len: usize,
    /// Sequence the next successful log will assign.
    pub(crate) next_sequence: u64,
    /// Saturating count of records dropped by eviction.
    pub(crate) dropped: u64,
    /// Fullness behavior.
    pub(crate) policy: OverflowPolicy,
}

impl<'a> KernelLog<'a> {
    /// Validates the backing, clears every slot, and builds the empty
    /// log whose sequence starts at `FIRST_SEQUENCE`.
    ///
    /// Convenience wrapper over [`KernelLog::new_with_sequence`].
    // CEP:WHAT: Constructs an empty log over caller-provided backing with the sequence starting at zero.
    // CEP:WHY: The common entry point; delegating to new_with_sequence keeps one validation path.
    // CEP:STATUS: complete
    // CEP:FAILURE: KlogError::InvalidArgument for an empty backing; no state exists on error.
    // CEP:ASSUMES: The caller owns the backing exclusively for the log's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(capacity) clearing pass; allocation-free.
    // CEP:EVIDENCE: test_ring_eviction_fifo_and_drop_counter (constructor validation and the default policy) in tests/klog_ring_rate_tests.rs; harness CS-b48.
    // CEP:SECURITY: The clearing pass writes LogRecord::EMPTY, so no stale record from previous use of the memory is observable.
    pub fn new(backing: &'a mut [LogRecord]) -> Result<Self, KlogError> {
        KernelLog::new_with_sequence(backing, OverflowPolicy::EvictOldest, FIRST_SEQUENCE)
    }

    /// Validates the backing, clears every slot, and builds the empty
    /// log whose next sequence is the caller's value.
    ///
    /// The restoration path: a caller that persisted the last sequence
    /// (for example a crash-dump capture across a reboot) reconstructs
    /// the log without renumbering. `u64::MAX` is a legal argument: it
    /// is the exhausted state, in which every `log` call refuses with
    /// `KlogError::SequenceOverflow` (the ceiling is therefore reachable
    /// and testable without 2^64 calls).
    // CEP:ID: CS-a125
    // CEP:WHAT: Constructs an empty log over caller-provided backing with a caller-supplied next sequence (the restoration path), validating the backing.
    // CEP:WHY: Sequence continuity across log re-creation is what keeps post-mortem ordering trustworthy when the ring is rebuilt after a dump capture or reboot; without this constructor the ceiling state would also be untestable without 2^64 operations (the same restoration rationale as the civ-sync lock-debugging constructors).
    // CEP:STATUS: complete
    // CEP:FAILURE: KlogError::InvalidArgument for an empty backing (the zero-slot case; any nonzero backing is legal and its whole length is the ring capacity, every slot cleared to the empty record); no state exists on error.
    // CEP:ASSUMES: The caller owns the backing exclusively; the restored next_sequence is the persisted value (u64::MAX models the exhausted ceiling).
    // CEP:COST: O(1) validation plus one O(capacity) clearing pass (capacity u64-pair stores at the shipped 40-byte records); allocation-free.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a log over caller-supplied slots cannot guarantee a deterministic fresh state (ring metadata valid, stale records never observable) without writing every slot once; the construction performs exactly that pass plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: test_ring_fail_closed_transactional (backing validation), test_sequence_monotonic_and_overflow_refusal (restoration and ceiling); harness CS-b48 (cleared-state invariants).
    // CEP:SECURITY: After construction no slot can surface a record the caller did not log; the restored sequence cannot collide with sequences already assigned by this instance (assignment is internal and monotonic from the restored value).
    pub fn new_with_sequence(
        backing: &'a mut [LogRecord],
        policy: OverflowPolicy,
        next_sequence: u64,
    ) -> Result<Self, KlogError> {
        if backing.len() < MIN_RING_CAPACITY {
            return Err(KlogError::InvalidArgument);
        }
        backing.fill(LogRecord::EMPTY);
        Ok(KernelLog {
            slots: backing,
            head: 0,
            len: 0,
            next_sequence,
            dropped: 0,
            policy,
        })
    }

    /// Appends one record: assigns the sequence, applies the overflow
    /// policy, and stores the fixed-format payload.
    ///
    /// Returns the assigned sequence. Precedence of checks: capacity
    /// under FailClosed, then the sequence ceiling; both refusals leave
    /// the ring byte-identical (no sequence is burned by a refusal).
    // CEP:ID: CS-a126
    // CEP:WHAT: Logs one event: monotonic sequence assignment (fail-closed at u64::MAX, never wrapped), overflow policy application (evict-oldest with a saturating drop counter or fail-closed typed error), and the O(1) ring store.
    // CEP:WHY: design.md 3.1 kernel logging: the ring is the post-mortem evidence store; monotonic sequences make the evidence orderable, the fail-closed ceiling prevents silent renumbering (a wrapped sequence would forge "earlier" evidence), and the documented eviction decision keeps the newest evidence under pressure.
    // CEP:STATUS: complete
    // CEP:FAILURE: KlogError::RingFull when the policy is FailClosed and the ring is at capacity (state unchanged, sequence unburned); KlogError::SequenceOverflow when the next sequence is u64::MAX (state unchanged: the ceiling is a refusal, not a wrap); Ok(sequence) otherwise.
    // CEP:ASSUMES: level, facility, message_id, args, and timestamp_token are caller values recorded verbatim (no validation: the caller owns message-id registration discipline); the ring is single-owner at call time.
    // CEP:COST: O(1): two comparisons, one ceiling-guarded increment (the u64::MAX refusal precedes it, so the add cannot overflow), one modulo, one 40-byte store; the eviction arm adds one saturating increment; no allocation, no scans.
    // CEP:EVIDENCE: test_ring_eviction_fifo_and_drop_counter (evict arm), test_ring_fail_closed_transactional (refusal arms, byte-identical state), test_sequence_monotonic_and_overflow_refusal (ceiling); harness CS-b48 (monotonicity and length bound over symbolic sequences).
    // CEP:SECURITY: The sequence is assigned internally, so no caller can forge or regress evidence order; the eviction counter is saturating, so eviction pressure cannot wrap the accounting into invisibility.
    pub fn log(
        &mut self,
        level: LogLevel,
        facility: LogFacility,
        message_id: u16,
        arg0: u64,
        arg1: u64,
        timestamp_token: u64,
    ) -> Result<u64, KlogError> {
        if self.policy == OverflowPolicy::FailClosed && self.len == self.slots.len() {
            return Err(KlogError::RingFull);
        }
        if self.next_sequence == u64::MAX {
            return Err(KlogError::SequenceOverflow);
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence + 1;
        if self.len == self.slots.len() {
            self.head = (self.head + 1) % self.slots.len();
            self.dropped = self.dropped.saturating_add(1);
        } else {
            self.len += 1;
        }
        let tail = (self.head + self.len - 1) % self.slots.len();
        self.slots[tail] = LogRecord {
            level,
            facility,
            sequence,
            timestamp_token,
            message_id,
            arg0,
            arg1,
        };
        Ok(sequence)
    }

    /// Removes and returns the oldest live record; `None` when empty.
    // CEP:ID: CS-a127
    // CEP:WHAT: Pops the oldest live record from the ring in FIFO order.
    // CEP:WHY: The drain contract (design.md 3.1 logging read path, design.md 17.2 dump path): evidence leaves the ring in exactly the order it entered, which is what the sequence numbers and the dump writer agree on.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None on the empty ring; no other failure path; no panic (head advances modulo the validated nonzero capacity).
    // CEP:ASSUMES: The ring is single-owner at call time.
    // CEP:COST: O(1): one length check, one 40-byte load, one modulo, one decrement.
    // CEP:EVIDENCE: FIFO assertions in test_ring_eviction_fifo_and_drop_counter; harness CS-b48 (drain order matches log order over symbolic sequences).
    // CEP:SECURITY: Only records previously written by log are returned (the empty slots behind head are unreachable, pinned by CS-b48).
    pub fn pop_oldest(&mut self) -> Option<LogRecord> {
        if self.len == 0 {
            return None;
        }
        let record = self.slots[self.head];
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(record)
    }

    /// Borrowing iterator that drains the ring in FIFO order.
    // CEP:WHAT: Builds the FIFO drain iterator over the ring.
    // CEP:WHY: The dump writer and the serial sink (ticket CEP-119) consume the whole ring; an iterator is the allocation-free shape of that consumption.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; iteration ends when the ring is empty.
    // CEP:ASSUMES: The ring is single-owner for the iterator's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1) per item (delegates to pop_oldest).
    // CEP:EVIDENCE: drain order assertions in test_ring_eviction_fifo_and_drop_counter (tests/klog_ring_rate_tests.rs).
    // CEP:SECURITY: Yields only records written by log (pop_oldest contract).
    pub fn drain(&mut self) -> Drain<'_, 'a> {
        Drain { log: self }
    }

    /// Number of live records.
    // CEP:WHAT: Reports the live record count.
    // CEP:WHY: The length bound (len <= capacity) is a Kani-proven invariant; the getter is the observable witness for tests and callers.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: harness CS-b48 (the bound itself).
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no live records remain.
    // CEP:WHAT: Reports ring emptiness.
    // CEP:WHY: The len getter needs its empty companion (the pair is the standard shape); the drain path's None contract is the same fact.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: emptiness assertions in tests/klog_ring_rate_tests.rs.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ring capacity (the backing length).
    // CEP:WHAT: Reports the ring capacity.
    // CEP:WHY: Fullness decisions (fail-closed callers) need the bound next to the count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: Fixed for the log's lifetime (the backing is borrowed exclusively).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions across tests/klog_ring_rate_tests.rs.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Saturating count of records dropped by eviction.
    // CEP:WHAT: Reports the saturating eviction counter.
    // CEP:WHY: The eviction policy's honesty clause: every dropped record is counted, so evidence loss is visible in the dump instead of silent (the counter saturates at the u64 ceiling rather than wrapping).
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: The counter saturates; 2^64 evictions are unreachable, and saturation (not wrap) is the documented boundary behavior.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: eviction-count assertions in test_ring_eviction_fifo_and_drop_counter.
    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// The state witness: (head, len, next_sequence, dropped).
    ///
    /// Owned copy for transactionality assertions across a mutation.
    // CEP:WHAT: Returns the owned state witness tuple (head, len, next_sequence, dropped).
    // CEP:WHY: Refusal transactionality (byte-identical state) is only assertable with an owned snapshot; the witness is the same rationale as the civ-sched queue state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: snapshot comparisons in test_ring_fail_closed_transactional and test_sequence_monotonic_and_overflow_refusal.
    pub fn state(&self) -> (usize, usize, u64, u64) {
        (self.head, self.len, self.next_sequence, self.dropped)
    }
}

/// FIFO drain iterator over a borrowed ring.
///
/// Each `next` pops the oldest live record; the iterator ends when the
/// ring is empty.
#[derive(Debug)]
pub struct Drain<'log, 'backing> {
    /// The borrowed ring being drained.
    log: &'log mut KernelLog<'backing>,
}

impl Iterator for Drain<'_, '_> {
    type Item = LogRecord;

    // CEP:WHAT: Advances the drain by popping the oldest live record.
    // CEP:WHY: The iterator contract over the ring's FIFO order; delegates to pop_oldest so there is exactly one drain mechanism.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None at ring exhaustion; no panic.
    // CEP:ASSUMES: Single ownership through the borrow.
    // CEP:COST: O(1) per item.
    // CEP:EVIDENCE: drain order assertions in test_ring_eviction_fifo_and_drop_counter (tests/klog_ring_rate_tests.rs).
    fn next(&mut self) -> Option<LogRecord> {
        self.log.pop_oldest()
    }
}
