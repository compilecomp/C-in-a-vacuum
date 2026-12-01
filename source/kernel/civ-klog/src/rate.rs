// CEP:FILE: source/kernel/civ-klog/src/rate.rs
// CEP:WHAT: The per-(facility, message_id) rate limiter: a fixed-size key table with window accounting (RATE_LIMIT_PER_WINDOW records inside a RATE_WINDOW_TICKS-wide window), the Allow and DropByRateLimit verdicts, a saturating drop counter, and fail-closed table-exhaustion and tick-regression errors.
// CEP:WHY: design.md 3.1 kernel logging under interrupt-storm and fault-cascade conditions: without a bound, one hot message id can evict every other record from the ring (evidence loss exactly when diversity of evidence matters most for post-mortem debugging); the limiter is the pure, transactional decision model the logging port composes with the ring.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: permit returns KlogError::RateTableFull when a new key arrives and the table is full (state unchanged) and KlogError::TickRegression when the tick is below a tracked key's window start (state unchanged); Ok(DropByRateLimit) when the tracked window is at the limit (only the saturating drop counter changes); Ok(Allow) with exactly the window accounting updated; no path panics (the window end uses saturating_add).
// CEP:ASSUMES: The caller advances the window tick (passes current ticks; windows are closed by time passing, not by an internal timer); one window is the half-open interval [window_start, window_start + RATE_WINDOW_TICKS); the table size RATE_TABLE_SLOTS bounds the number of distinct simultaneously-tracked keys; ticks are monotonic per the caller's contract (violations fail closed).
// CEP:COST: permit is O(RATE_TABLE_SLOTS) (a linear key scan over the fixed table, no allocation); new is O(1); every decision is one transition (transactional: an error or a drop changes no window accounting).
// CEP:EVIDENCE: window, regression, and table-exhaustion assertions in tests/klog_ring_rate_tests.rs; Kani harness CS-b49 proves the drop verdict only occurs at the limit, never below it, and that drops are transactional.
// CEP:SECURITY: A flooding caller cannot exhaust the limiter itself into unbounded state (fixed table, saturating counters); the fail-closed errors are visible, so the flooding source is identifiable instead of silently unbudgeted.

//! Per-key rate limiting for the kernel log path.

use crate::error::KlogError;
use crate::record::{LogFacility, LogLevel, MSG_RATE_LIMIT_DROP};

/// Window width in ticks: one window covers
/// `[window_start, window_start + RATE_WINDOW_TICKS)`.
pub const RATE_WINDOW_TICKS: u64 = 1000;

/// Records a single (facility, message_id) key may log inside one window
/// before the verdict becomes DropByRateLimit.
pub const RATE_LIMIT_PER_WINDOW: u16 = 8;

/// Number of distinct keys tracked simultaneously. A new key arriving
/// when the table is full fails closed with
/// `KlogError::RateTableFull` (the caller decides; the limiter does not
/// silently admit or silently drop).
pub const RATE_TABLE_SLOTS: usize = 8;

/// Window count of a freshly opened or reset window.
pub const FIRST_WINDOW_COUNT: u16 = 1;

/// One tracked key's window accounting.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct RateSlot {
    /// False when the slot is free.
    pub(crate) occupied: bool,
    /// Tracked key facility.
    pub(crate) facility: LogFacility,
    /// Tracked key message id.
    pub(crate) message_id: u16,
    /// First tick of the current window for this key.
    pub(crate) window_start: u64,
    /// Records already permitted in the current window.
    pub(crate) count: u16,
}

impl RateSlot {
    /// The free-slot sentinel.
    // CEP:WHAT: The constant free slot used to construct the empty table.
    // CEP:WHY: A named sentinel keeps the table construction literal-free and the empty state explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a constant.
    // CEP:ASSUMES: An unoccupied slot's accounting fields are unreachable.
    // CEP:COST: O(1) per slot initialization.
    // CEP:EVIDENCE: table assertions in tests/klog_ring_rate_tests.rs.
    const FREE: RateSlot = RateSlot {
        occupied: false,
        facility: LogFacility::Kernel,
        message_id: 0,
        window_start: 0,
        count: 0,
    };

    /// True when this slot tracks the given key.
    // CEP:WHAT: Matches a slot against a (facility, message_id) key.
    // CEP:WHY: The linear scan's per-slot predicate; one comparison pair, no allocation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: Unoccupied slots never match (the occupied flag is checked first).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: key-tracking assertions in tests/klog_ring_rate_tests.rs.
    pub(crate) fn matches(&self, facility: LogFacility, message_id: u16) -> bool {
        self.occupied && self.facility == facility && self.message_id == message_id
    }
}

/// The verdict of one `permit` call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RateVerdict {
    /// Record the message (the window accounting permits it).
    Allow,
    /// Drop the message: the key's window is at the limit; the drop
    /// counter has been incremented (saturating).
    DropByRateLimit,
}

/// The rate limiter state machine (pure, transactional).
///
/// Owns a fixed table of `RATE_TABLE_SLOTS` key windows and a saturating
/// drop counter. No time source: the caller supplies the window tick.
// CEP:WHAT: The RateLimiter structure: a fixed table of per-key windows and the saturating drop counter.
// CEP:WHY: Bounded, allocation-free rate accounting per design.md 3.1 logging under load; the fixed table is what keeps the limiter's own memory from growing with the number of flooding sources.
// CEP:STATUS: complete
// CEP:FAILURE: Only through the typed errors of permit.
// CEP:ASSUMES: Single-owner discipline (the mutable borrow); the caller advances the window tick.
// CEP:COST: O(RATE_TABLE_SLOTS) per permit (linear key scan), O(1) state size.
// CEP:EVIDENCE: harness CS-b49; tests CS-c106, CS-c107.
// CEP:SECURITY: Fields are crate-visible only for the proof harnesses; no field is public, so window accounting cannot be forged outside the crate.
#[derive(Debug)]
pub struct RateLimiter {
    /// Crate-visible for the Kani harnesses and the state witness.
    pub(crate) slots: [RateSlot; RATE_TABLE_SLOTS],
    /// Saturating count of DropByRateLimit verdicts.
    pub(crate) dropped: u64,
}

impl RateLimiter {
    /// The empty limiter: no keys tracked, no drops counted.
    // CEP:WHAT: Constructs the empty rate limiter.
    // CEP:WHY: The one entry point; the table starts free and the counter at zero.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) (the sentinel table is a constant).
    // CEP:EVIDENCE: fresh-state assertions across tests/klog_ring_rate_tests.rs.
    pub fn new() -> Self {
        RateLimiter {
            slots: [RateSlot::FREE; RATE_TABLE_SLOTS],
            dropped: 0,
        }
    }

    /// Decides one record for one key at the given window tick.
    ///
    /// Decision table for a tracked key: a tick below the window start
    /// fails closed (`TickRegression`); a tick at or past the window end
    /// opens a new window (Allow, count 1); otherwise a count below the
    /// limit allows (count increments) and a count at the limit drops
    /// (the drop counter increments, nothing else changes). A new key
    /// occupies a free slot (Allow, count 1) or fails closed with
    /// `RateTableFull` when the table is full.
    // CEP:ID: CS-a128
    // CEP:WHAT: The permit decision: per-(facility, message_id) window accounting with a fail-closed limit (DropByRateLimit only at the limit, never below), window expiry by tick advance, fail-closed tick regression and table exhaustion, and transactional state transitions.
    // CEP:WHY: The unbounded-flooding threat to the ring (evidence loss under an interrupt storm or fault cascade) is bounded by this decision: hot keys saturate at RATE_LIMIT_PER_WINDOW records per window, the loss is counted, and the limiter's own failure modes are typed and state-preserving rather than silent.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(KlogError::TickRegression) when window_tick is below the tracked key's window start (no mutation); Err(KlogError::RateTableFull) when the key is new and the table is full (no mutation); Ok(DropByRateLimit) exactly when the tracked window count is at RATE_LIMIT_PER_WINDOW (only the saturating drop counter mutates); Ok(Allow) otherwise with exactly the window accounting updated.
    // CEP:ASSUMES: The caller advances the window tick (time passing closes windows); the window end is window_start.saturating_add(RATE_WINDOW_TICKS), so a window_start near u64::MAX extends to the ceiling (the documented boundary: the last window never closes); keys are (facility, message_id) pairs; the level and args of the record are not part of the key.
    // CEP:COST: O(RATE_TABLE_SLOTS): one linear scan (8 slot comparisons at the shipped constant); the decision itself is O(1) comparisons and one table write; no allocation.
    // CEP:EVIDENCE: test_rate_limit_window_and_regression (window expiry, regression refusal, drop-at-limit), test_rate_table_full_fail_closed (table exhaustion); harness CS-b49 (drop only at the limit, transactional drops, over symbolic ticks within the bound).
    // CEP:SECURITY: The verdict is a total function of the state and arguments: a flooding key cannot forge Allow, cannot reset another key's window (keys are disjoint), and cannot evade the limit through tick games (regression fails closed).
    pub fn permit(
        &mut self,
        facility: LogFacility,
        message_id: u16,
        window_tick: u64,
    ) -> Result<RateVerdict, KlogError> {
        let mut tracked: Option<usize> = None;
        let mut free: Option<usize> = None;
        let mut index = 0;
        while index < RATE_TABLE_SLOTS {
            let slot = self.slots[index];
            if slot.matches(facility, message_id) {
                tracked = Some(index);
            } else if !slot.occupied && free.is_none() {
                free = Some(index);
            }
            index += 1;
        }
        if let Some(slot_index) = tracked {
            let window_start = self.slots[slot_index].window_start;
            let count = self.slots[slot_index].count;
            let window_end = window_start.saturating_add(RATE_WINDOW_TICKS);
            if window_tick < window_start {
                return Err(KlogError::TickRegression);
            }
            if window_tick >= window_end {
                self.slots[slot_index].window_start = window_tick;
                self.slots[slot_index].count = FIRST_WINDOW_COUNT;
                return Ok(RateVerdict::Allow);
            }
            if count < RATE_LIMIT_PER_WINDOW {
                self.slots[slot_index].count = count + 1;
                return Ok(RateVerdict::Allow);
            }
            self.dropped = self.dropped.saturating_add(1);
            return Ok(RateVerdict::DropByRateLimit);
        }
        if let Some(slot_index) = free {
            self.slots[slot_index] = RateSlot {
                occupied: true,
                facility,
                message_id,
                window_start: window_tick,
                count: FIRST_WINDOW_COUNT,
            };
            return Ok(RateVerdict::Allow);
        }
        Err(KlogError::RateTableFull)
    }

    /// Saturating count of DropByRateLimit verdicts so far.
    // CEP:WHAT: Reports the saturating drop counter.
    // CEP:WHY: Rate-limit loss must be visible in the dump (the same honesty clause as the ring's eviction counter); saturation prevents wraparound from hiding the loss.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: The counter saturates; 2^64 drops are unreachable.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: drop-count assertions in test_rate_limit_window_and_regression.
    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Number of occupied key slots.
    // CEP:WHAT: Reports the occupied-slot count.
    // CEP:WHY: Table-exhaustion behavior is only observable next to the occupancy bound; the getter is the witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: Occupancy only grows through successful key insertion.
    // CEP:COST: O(RATE_TABLE_SLOTS).
    // CEP:EVIDENCE: occupancy assertions in test_rate_table_full_fail_closed.
    pub fn active_slots(&self) -> usize {
        let mut occupied = 0;
        let mut index = 0;
        while index < RATE_TABLE_SLOTS {
            if self.slots[index].occupied {
                occupied += 1;
            }
            index += 1;
        }
        occupied
    }
}

impl Default for RateLimiter {
    // CEP:WHAT: The default constructor, identical to new.
    // CEP:WHY: Clippy's new_without_default contract; one behavior, no second code path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: clippy gate over the workspace.
    fn default() -> Self {
        RateLimiter::new()
    }
}

/// The rate-limit drop message the logging port records when a verdict
/// is DropByRateLimit: message id, level, and the fixed argument pair.
// CEP:WHAT: Builds the fixed drop-record fields for a DropByRateLimit verdict (message id MSG_RATE_LIMIT_DROP, level Warn, arg0 the drop total, arg1 the window tick).
// CEP:WHY: The logging port needs one canonical drop record so the counter and the evidence agree; a pure function keeps the convention out of the port's hands and testable.
// CEP:STATUS: complete
// CEP:FAILURE: none; a pure constructor of the field tuple.
// CEP:ASSUMES: The port supplies the drop total from dropped_count and the window tick it passed to permit.
// CEP:COST: O(1).
// CEP:EVIDENCE: argument conventions asserted in test_pipeline_rate_log_codec.
// CEP:SECURITY: Fixed fields only; no caller data flows into the drop record.
pub fn drop_record_fields(drop_total: u64, window_tick: u64) -> (LogLevel, u16, u64, u64) {
    (LogLevel::Warn, MSG_RATE_LIMIT_DROP, drop_total, window_tick)
}
