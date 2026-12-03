// CEP:FILE: source/kernel/civ-klog/src/crash.rs
// CEP:WHAT: The crash recorder (design.md 17.2): the five-reason crash-cause PanicReason taxonomy with its total discriminant codec, the fixed PanicRecord, and the bounded first-come-first-kept store with fail-closed overflow (refused counter) and FIFO drain for the crash-dump writer.
// CEP:WHY: design.md 17.2 recovery components require a crash recorder: panic evidence must survive the failure it describes; the store deliberately preserves the EARLIEST records (the root cause of a cascade, the opposite trade-off of the log ring's newest-wins eviction, recorded as a documented decision), and the writer that drains to persistent storage is the declared integration point (ticket CEP-121).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: record returns KlogError::CrashStoreFull when the store is at capacity (the refused counter saturates; the store is unchanged); pop_next returns None when the store is empty; no path panics (all ring arithmetic is modulo the fixed constant capacity).
// CEP:ASSUMES: PanicReason is a distinct taxonomy from civ-exn's PanicReason, not a duplication (ticket CEP-120, closed: the stale duplication premise predates the design.md restructure — this crate's set names the crash-recorder causes; civ-exn's names the fatal-path abort classes AssertionFailure/DoubleFault/MachineCheck/UnsupportedFeature/CorruptState; this crate must not depend on civ-exn: the panic path cannot pay a dependency edge); the crash-dump writer consumes the drain (ticket CEP-121); single-owner discipline (the mutable borrow) until the port adds the panic-path locking (ticket CEP-119).
// CEP:COST: record and pop_next are O(1) (one modulo, one 16-byte store or load, O(1) counters); the store is a fixed CRASH_CAPACITY array (no allocation, no growth); the drain is O(len) total.
// CEP:EVIDENCE: capacity, refusal, and FIFO assertions in tests/klog_tests.rs; Kani harness CS-b51 proves boundedness, exact classification, and FIFO drain order over symbolic (reason, token) sequences.
// CEP:SECURITY: Panic details are u64 tokens with the assertion convention defined in src/assert.rs; unknown reason bytes fail closed through from_u8 (None) instead of entering the store; the store cannot be filled past capacity by a cascade (fail closed, counted).

//! Crash recorder for kernel panic evidence (design.md 17.2).

use crate::error::KlogError;

/// Number of panic records the store keeps. Fail-closed beyond this.
pub const CRASH_CAPACITY: usize = 8;

/// Code of [`PanicReason::AssertionFailed`].
pub const REASON_ASSERTION_CODE: u8 = 0;
/// Code of [`PanicReason::MemoryFault`].
pub const REASON_MEMORY_CODE: u8 = 1;
/// Code of [`PanicReason::NullDereference`].
pub const REASON_NULL_CODE: u8 = 2;
/// Code of [`PanicReason::StackOverflow`].
pub const REASON_STACK_CODE: u8 = 3;
/// Code of [`PanicReason::WatchdogExpired`].
pub const REASON_WATCHDOG_CODE: u8 = 4;
/// Number of registered panic reasons (the closed set's size).
pub const REASON_COUNT: u8 = 5;

/// Why the kernel panicked (the crash-recorder cause set).
///
/// Relationship notice: this enum is a distinct taxonomy from civ-exn's
/// PanicReason, not a duplicate of it (ticket CEP-120, closed). The stale
/// duplication premise predates the design.md restructure: the current
/// civ-exn enumeration names the fatal-path abort classes
/// (AssertionFailure, DoubleFault, MachineCheck, UnsupportedFeature,
/// CorruptState), while this enumeration names the crash-recorder causes
/// the recorder and the crash-dump codec classify (assertion failures,
/// memory faults, null dereferences, stack exhaustion, watchdog
/// expiry). The panic path cannot pay a dependency edge on the exception
/// crate, so no type is shared; the mapping from a fatal-path class to
/// the crash cause the recorder records is the caller's documented
/// decision at the integration boundary, not an enum-level
/// synchronization obligation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PanicReason {
    /// A kernel assertion failed (design.md 3.1, 17.1).
    AssertionFailed,
    /// A kernel-mode memory access fault (design.md 17.1).
    MemoryFault,
    /// A null pointer dereference in kernel mode.
    NullDereference,
    /// A kernel stack guard-page hit.
    StackOverflow,
    /// A watchdog deadline expired (design.md 17.2).
    WatchdogExpired,
}

impl PanicReason {
    /// Maps a codec byte to a reason; `None` for every unregistered
    /// byte. Total over the full u8 range.
    // CEP:WHAT: Decodes the panic reason discriminant, accepting exactly the five registered codes.
    // CEP:WHY: The crash-dump reader parses stored reason bytes back into the taxonomy; unknown bytes must fail closed (None) instead of fabricating a reason (threat model TM-2 at the dump boundary).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over u8.
    // CEP:ASSUMES: The closed set is the five constants above; it is the crash-recorder cause set, deliberately distinct from civ-exn's fatal-path classes (ticket CEP-120, closed).
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: total-range sweep in test_enum_codecs_total_over_code_space.
    pub fn from_u8(code: u8) -> Option<Self> {
        match code {
            REASON_ASSERTION_CODE => Some(PanicReason::AssertionFailed),
            REASON_MEMORY_CODE => Some(PanicReason::MemoryFault),
            REASON_NULL_CODE => Some(PanicReason::NullDereference),
            REASON_STACK_CODE => Some(PanicReason::StackOverflow),
            REASON_WATCHDOG_CODE => Some(PanicReason::WatchdogExpired),
            _ => None,
        }
    }

    /// Maps the reason to its codec byte (the inverse of `from_u8`).
    // CEP:WHAT: Encodes the panic reason as its registered code byte.
    // CEP:WHY: MSG_PANIC_RECORDED's arg0 convention carries the reason discriminant; the mapping is explicit so the convention is stated in code.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the five variants.
    // CEP:ASSUMES: The codes are this taxonomy's own codec contract (0..4, REASON_COUNT); no cross-crate discriminant equality is claimed (ticket CEP-120, closed).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: round-trip assertions in test_enum_codecs_total_over_code_space.
    pub fn as_u8(self) -> u8 {
        match self {
            PanicReason::AssertionFailed => REASON_ASSERTION_CODE,
            PanicReason::MemoryFault => REASON_MEMORY_CODE,
            PanicReason::NullDereference => REASON_NULL_CODE,
            PanicReason::StackOverflow => REASON_STACK_CODE,
            PanicReason::WatchdogExpired => REASON_WATCHDOG_CODE,
        }
    }
}

/// One recorded panic: the reason and the detail token (the convention
/// of the token is the producer's; assertions pack per
/// src/assert.rs).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PanicRecord {
    /// Why the kernel panicked.
    pub reason: PanicReason,
    /// Producer-defined detail token.
    pub detail: u64,
}

impl PanicRecord {
    /// The empty record used to initialize the store; never observable
    /// through the API (only records written by `record` are
    /// readable).
    // CEP:WHAT: The constant empty panic record used to initialize the store.
    // CEP:WHY: A named sentinel keeps initialization literal-free and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a constant.
    // CEP:ASSUMES: The sentinel is unreachable through record or pop_next.
    // CEP:COST: O(1) per slot.
    // CEP:EVIDENCE: harness CS-b51 (only written records are readable).
    pub const EMPTY: PanicRecord = PanicRecord {
        reason: PanicReason::AssertionFailed,
        detail: 0,
    };
}

/// The bounded panic-evidence store (design.md 17.2 crash recorder).
///
/// Policy decision, documented: first-come-first-kept. The earliest
/// records of a panic cascade are the root cause; the store therefore
/// refuses (fail closed, saturating refused counter) instead of evicting,
/// the opposite trade-off of the log ring's EvictOldest (there the
/// newest evidence wins; here the first evidence wins). The crash-dump
/// writer drains the store (ticket CEP-121).
// CEP:WHAT: The CrashRecorder structure: a fixed-capacity FIFO ring of panic records over an owned array with a saturating refused counter.
// CEP:WHY: design.md 17.2 crash recorder: bounded, allocation-free panic evidence that survives the failure it describes; the owned fixed array (not caller backing) is deliberate because the recorder must not depend on allocator or caller state surviving the panic.
// CEP:STATUS: complete
// CEP:FAILURE: Only through KlogError::CrashStoreFull on record at capacity.
// CEP:ASSUMES: CRASH_CAPACITY bounds the cascade evidence kept; single-owner discipline until the port adds panic-path locking (ticket CEP-119); PanicReason is the crash-cause taxonomy, deliberately distinct from civ-exn's fatal-path classes (ticket CEP-120, closed).
// CEP:COST: O(1) record and pop_next; state is CRASH_CAPACITY records plus two usize indices and one u64 counter.
// CEP:EVIDENCE: harness CS-b51; tests CS-c109.
// CEP:SECURITY: Fields are crate-visible only for the proof harnesses; no field is public, so the store's contents and counters cannot be forged outside the crate.
#[derive(Debug)]
pub struct CrashRecorder {
    /// Crate-visible for the Kani harnesses and the state witness.
    pub(crate) slots: [PanicRecord; CRASH_CAPACITY],
    /// Index of the oldest record.
    pub(crate) head: usize,
    /// Number of stored records.
    pub(crate) len: usize,
    /// Saturating count of records refused after the store filled.
    pub(crate) refused: u64,
}

impl CrashRecorder {
    /// The empty store.
    // CEP:WHAT: Constructs the empty crash recorder.
    // CEP:WHY: One entry point; the fixed array is the sentinel constant, so construction touches no caller memory.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) (the sentinel array is a constant).
    // CEP:EVIDENCE: fresh-state assertions in test_crash_recorder_fifo_and_fail_closed.
    pub fn new() -> Self {
        CrashRecorder {
            slots: [PanicRecord::EMPTY; CRASH_CAPACITY],
            head: 0,
            len: 0,
            refused: 0,
        }
    }

    /// Stores one panic record.
    ///
    /// Fail closed at capacity: the store keeps the earliest evidence
    /// and the saturating `refused` counter makes the loss visible.
    // CEP:ID: CS-a130
    // CEP:WHAT: Records one panic (reason, detail token), fail-closed at CRASH_CAPACITY with a saturating refused counter and no state change on refusal.
    // CEP:WHY: design.md 17.2 crash recorder: the earliest panic in a cascade is the root cause, so the store refuses rather than evicts (documented decision, the opposite of the log ring's newest-wins eviction); the refusal is counted, never silent.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(KlogError::CrashStoreFull) when the store already holds CRASH_CAPACITY records; the store is byte-identical on the refusal and the refused counter saturates (never wraps).
    // CEP:ASSUMES: The caller (the exception path or the assertion port) passes the reason and the producer's detail token; ordering with the real abort is the port's contract (ticket CEP-119).
    // CEP:COST: O(1): one length comparison, one 16-byte store, one increment.
    // CEP:EVIDENCE: test_crash_recorder_fifo_and_fail_closed (capacity exactness, refusal, counter); harness CS-b51 (boundedness and classification over symbolic inputs).
    // CEP:SECURITY: A cascade cannot overwrite the root-cause evidence (fail closed), and the refusal count keeps the suppressed record count visible to the dump writer.
    pub fn record(&mut self, reason: PanicReason, detail: u64) -> Result<(), KlogError> {
        if self.len == CRASH_CAPACITY {
            self.refused = self.refused.saturating_add(1);
            return Err(KlogError::CrashStoreFull);
        }
        let tail = (self.head + self.len) % CRASH_CAPACITY;
        self.slots[tail] = PanicRecord { reason, detail };
        self.len += 1;
        Ok(())
    }

    /// Removes and returns the oldest stored record; `None` when empty.
    ///
    /// The crash-dump writer's drain primitive (design.md 17.2,
    /// integration point, ticket CEP-121).
    // CEP:WHAT: Pops the oldest stored panic record in FIFO order.
    // CEP:WHY: The crash-dump writer consumes the store in record order; FIFO is the order the cascade happened in, which is the order a post-mortem reader needs.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None on the empty store; no panic (head advances modulo the constant capacity).
    // CEP:ASSUMES: Single-owner discipline at call time.
    // CEP:COST: O(1): one length check, one 16-byte load, one modulo, one decrement.
    // CEP:EVIDENCE: FIFO assertions in test_crash_recorder_fifo_and_fail_closed; harness CS-b51.
    // CEP:SECURITY: Only records written by record are returned (the slots behind head are unreachable, pinned by CS-b51).
    pub fn pop_next(&mut self) -> Option<PanicRecord> {
        if self.len == 0 {
            return None;
        }
        let record = self.slots[self.head];
        self.head = (self.head + 1) % CRASH_CAPACITY;
        self.len -= 1;
        Some(record)
    }

    /// Number of stored records.
    // CEP:WHAT: Reports the stored record count.
    // CEP:WHY: The boundedness invariant (len <= CRASH_CAPACITY) needs its observable witness next to the bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: harness CS-b51 (the bound itself).
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no records are stored.
    // CEP:WHAT: Reports store emptiness.
    // CEP:WHY: The len getter's empty companion.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: emptiness assertions in test_crash_recorder_fifo_and_fail_closed.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Saturating count of records refused after the store filled.
    // CEP:WHAT: Reports the saturating refused counter.
    // CEP:WHY: The first-come-first-kept policy's honesty clause: refused records are counted so the dump writer can report the cascade's true size.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: The counter saturates; 2^64 refusals are unreachable.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: refusal-count assertions in test_crash_recorder_fifo_and_fail_closed.
    pub fn refused_count(&self) -> u64 {
        self.refused
    }

    /// The state witness: (head, len, refused).
    // CEP:WHAT: Returns the owned state witness tuple (head, len, refused).
    // CEP:WHY: Refusal transactionality is only assertable with an owned snapshot.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: snapshot comparisons in test_crash_recorder_fifo_and_fail_closed.
    pub fn state(&self) -> (usize, usize, u64) {
        (self.head, self.len, self.refused)
    }
}

impl Default for CrashRecorder {
    // CEP:WHAT: The default constructor, identical to new.
    // CEP:WHY: Clippy's new_without_default contract; one behavior, no second code path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: clippy gate over the workspace.
    fn default() -> Self {
        CrashRecorder::new()
    }
}
