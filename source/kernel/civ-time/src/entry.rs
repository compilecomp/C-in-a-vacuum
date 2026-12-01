// CEP:FILE: source/kernel/civ-time/src/entry.rs
// CEP:WHAT: The wheel's plain data records: the stored timer entry (identifier, deadline, period, callback token) that travels through cascades and re-arms, the delivered expiry record with its re-arm outcome, and the identifier layout constant that packs a backing position with a generation.
// CEP:WHY: design.md 2.3 timers must be movable data (cascade and re-arm relocate entries without re-minting identifiers) and design.md 3.4 expiry dispatch consumes data records, not callbacks; isolating the records keeps the wheel's mutation paths free of layout details and the caller's expiry surface opaque (CIV-REQ-004/009).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; both record types are plain data with no failure paths; the empty constructors are total.
// CEP:ASSUMES: Field semantics are enforced exclusively by TimerWheel (private fields prevent forgery of identifiers, deadlines, or outcomes outside the crate); the identifier layout is position bits above GENERATION_SHIFT and generation bits below it.
// CEP:COST: O(1) per constructor and accessor; Copy types with no drop glue.
// CEP:EVIDENCE: record movement and expiry assertions in source/kernel/civ-time/tests/time_tests.rs; Kani harnesses in source/kernel/civ-time/src/proofs.rs.
// CEP:SECURITY: Entries are the stored authority boundary: a caller cannot forge a live timer or a re-arm outcome because every field is crate-private.

//! Timer entry and expiry records.

/// Bit position where the generation field begins in a timer identifier.
// CEP:WHAT: The identifier layout constant separating position bits from generation bits.
// CEP:WHY: Timer identifiers pack the flat home position above bit 16 and the u16 generation below it; naming the split keeps the encoding defined in exactly one constant (the civ-proc pattern), so minting and resolution cannot drift apart.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Positions never reach 1 << GENERATION_SHIFT (WHEEL_POSITIONS is 1024 at the shipped constants, so eleven bits suffice).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: identifier round-trip and staleness tests in tests/time_tests.rs; Kani harness proof_cancel_fail_closed.
pub const GENERATION_SHIFT: u32 = 16;

/// One timer entry as stored in a slot ring.
///
/// An entry is the full timer state: the opaque identifier minted at
/// schedule time (it travels with the entry through cascades and
/// re-arms), the absolute deadline tick, the re-arm period (zero for
/// a one-shot), and the caller's callback token delivered on expiry.
// CEP:WHAT: The timer entry record stored in a slot ring position.
// CEP:WHY: The entry must be self-contained because cascading moves entries between slots without re-minting identifiers; a plain Copy record keeps the movement one struct copy and the identifier stable for cancellation (design.md 3.4 timer support).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Field semantics are enforced exclusively by TimerWheel; private fields prevent forgery of identifiers or deadlines outside the wheel.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: entry movement tests in tests/time_tests.rs.
// CEP:SECURITY: Fields are crate-visible only; a caller cannot forge a live timer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct WheelEntry {
    pub(crate) timer_id: u64,
    pub(crate) deadline: u64,
    pub(crate) period: u16,
    pub(crate) callback_token: u64,
}

impl WheelEntry {
    /// The empty slot value for backing-store initialization.
    // CEP:WHAT: Constructs the empty timer entry value.
    // CEP:WHY: Caller-provided backing memory must never surface as a live timer; one named empty value makes the initialization contract mechanical (the civ-proc ProcEntry pattern).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Liveness is determined by the owning slot's ring metadata, never by the entry contents.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: backing validation tests in tests/time_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            timer_id: 0,
            deadline: 0,
            period: 0,
            callback_token: 0,
        }
    }

    /// Builds one stored entry (crate-internal: the wheel is the only
    /// producer of timer entries).
    // CEP:WHAT: Constructs one stored timer entry from schedule-time data.
    // CEP:WHY: The wheel's schedule path is the single producer of entries; a crate-visible constructor keeps the private-field boundary while the mint site stays one call.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The identifier is the freshly minted one; the deadline is strictly in the future.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: identifier round-trip tests in tests/time_tests.rs.
    #[inline]
    pub(crate) const fn stored(
        timer_id: u64,
        deadline: u64,
        period: u16,
        callback_token: u64,
    ) -> Self {
        Self {
            timer_id,
            deadline,
            period,
            callback_token,
        }
    }

    /// Copies this entry with a new deadline (crate-internal: the
    /// re-arm path preserves every other field).
    // CEP:WHAT: Copies one entry with a replaced deadline.
    // CEP:WHY: Periodic re-arm is the same logical timer at the next period multiple; one crate-visible copy function keeps the identifier, period, and token carry-along single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The new deadline is strictly after the wheel's current tick (the re-arm contract).
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: periodic re-arm tests in tests/time_tests.rs.
    #[inline]
    pub(crate) const fn rearmed_at(&self, deadline: u64) -> Self {
        Self {
            deadline,
            timer_id: self.timer_id,
            period: self.period,
            callback_token: self.callback_token,
        }
    }
}

/// One expired timer as reported by one wheel tick.
///
/// The record carries the caller's callback token (an opaque u64 the
/// scheduler attaches at schedule time) and whether a periodic timer
/// re-armed: `rearmed` is false for one-shot timers and for periodic
/// timers whose re-arm was rejected by slot capacity or deadline
/// arithmetic (those also increment the wheel's dropped-entry
/// counter).
// CEP:WHAT: The expiry record delivered by one tick.
// CEP:WHY: The scheduler consumes expiries as data (design.md 3.4); the token indirection keeps the wheel free of function pointers while the rearmed flag makes a rejected re-arm visible per timer instead of only in the aggregate counter.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The token is opaque to the wheel; the caller defines its meaning.
// CEP:COST: O(1) per accessor; Copy type with no drop glue.
// CEP:EVIDENCE: expiry assertions across the test matrix.
// CEP:SECURITY: Delivers only data the caller itself supplied at schedule time (CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FiredTimer {
    timer_id: u64,
    callback_token: u64,
    rearmed: bool,
}

impl FiredTimer {
    /// The empty record value for output-buffer initialization.
    // CEP:WHAT: Constructs the empty expiry record.
    // CEP:WHY: Callers size the output slice at FIRE_CAPACITY and need a named initializer for it.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Records are meaningful only as filled by the wheel's tick.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: output sizing tests in tests/time_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            timer_id: 0,
            callback_token: 0,
            rearmed: false,
        }
    }

    /// Builds one filled record (crate-internal: the wheel is the only
    /// producer of expiry records).
    // CEP:WHAT: Constructs one filled expiry record from the fired entry's data.
    // CEP:WHY: The wheel's expiry path is the single producer of records; a crate-visible constructor keeps the private-field boundary while avoiding struct-literal duplication at the fire site.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The fields are exactly the fired entry's identifier and token plus the re-arm outcome.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: expiry assertions across the test matrix.
    #[inline]
    pub(crate) const fn filled(timer_id: u64, callback_token: u64, rearmed: bool) -> Self {
        Self {
            timer_id,
            callback_token,
            rearmed,
        }
    }

    /// The opaque timer identifier that expired.
    // CEP:WHAT: Returns the expired timer's identifier.
    // CEP:WHY: The caller correlates the expiry with its own timer bookkeeping by the identifier it received from schedule.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: expiry assertions across the test matrix.
    #[inline]
    pub const fn timer_id(self) -> u64 {
        self.timer_id
    }

    /// The caller-supplied callback token of the expired timer.
    // CEP:WHAT: Returns the expired timer's callback token.
    // CEP:WHY: The token is the dispatch handle for the expiry action; the wheel never interprets it (no function pointers in the model).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The token is opaque to the wheel.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: token assertions in tests/time_tests.rs.
    #[inline]
    pub const fn callback_token(self) -> u64 {
        self.callback_token
    }

    /// Whether the expired timer re-armed for its next period.
    // CEP:WHAT: Returns whether a periodic timer re-armed at expiry.
    // CEP:WHY: A rejected re-arm must be visible on the record itself, not only in the aggregate dropped-entry counter, so the caller's failure handling is per timer (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: False is the correct value for one-shot timers by definition.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: re-arm and drop tests in tests/time_tests.rs.
    #[inline]
    pub const fn rearmed(self) -> bool {
        self.rearmed
    }
}
