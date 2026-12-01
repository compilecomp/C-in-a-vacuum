// CEP:FILE: source/kernel/civ-time/src/error.rs
// CEP:WHAT: Error enum for the timer and monotonic-time model covering every failure mode of its public API: construction validation, stale and beyond-horizon deadlines, wheel and output capacity, untrusted timer identifiers, level bounds, tick-counter exhaustion, and the storm guard.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every schedule, cancel, tick, level query, and re-arm classification failure nameable at call sites and in proofs instead of a panic or a silent drop.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 43 bytes (DeadlineBeyondHorizon); no allocation.
// CEP:EVIDENCE: display assertions in test_fresh_wheel_empty_and_backing_validated and test_clock_policy_decisions in source/kernel/civ-time/tests/time_tests.rs.
// CEP:SECURITY: Error variants leak no wheel internals beyond the failing timer identifier itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the timer and monotonic-time model.

use core::fmt;

/// Every failure the timer and monotonic-time model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the timer and monotonic-time model.
// CEP:WHY: One total error enum makes every wheel, clock, and policy failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 43 bytes); no allocation.
// CEP:EVIDENCE: display assertions in tests/time_tests.rs.
// CEP:SECURITY: Variants leak no wheel internals beyond the failing identifier (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TimeError {
    /// A constructor argument is structurally invalid (backing length, zero guard window).
    InvalidArgument,
    /// The deadline is at or before the current tick, so it is not a future deadline.
    DeadlineNotFuture,
    /// The deadline is at or past the wheel's lookahead horizon of TICK_HORIZON ticks.
    DeadlineBeyondHorizon,
    /// The target slot ring already holds SLOT_RING entries.
    WheelFull,
    /// The expiry output slice is shorter than FIRE_CAPACITY records.
    OutputTooSmall,
    /// The timer identifier's position component is outside the wheel's backing.
    InvalidTimerId,
    /// The timer identifier is not a live timer in this wheel.
    TimerNotFound,
    /// The level index is outside the configured level count.
    LevelOutOfRange,
    /// The tick counter is at u64::MAX, so it cannot advance.
    TickOverflow,
    /// A re-arm arrived inside the storm-guard window.
    ReArmTooEarly,
}

impl fmt::Display for TimeError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable timer failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 43 bytes (DeadlineBeyondHorizon); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_fresh_wheel_empty_and_backing_validated and test_clock_policy_decisions in tests/time_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            TimeError::InvalidArgument => "invalid argument for the time model",
            TimeError::DeadlineNotFuture => "deadline is not in the future",
            TimeError::DeadlineBeyondHorizon => "deadline is beyond the wheel lookahead horizon",
            TimeError::WheelFull => "timer slot ring has no free entry",
            TimeError::OutputTooSmall => "expiry output slice is too small",
            TimeError::InvalidTimerId => "timer id is not addressable by this wheel",
            TimeError::TimerNotFound => "timer id is not a live timer",
            TimeError::LevelOutOfRange => "level index outside the configured levels",
            TimeError::TickOverflow => "tick counter exhausted the u64 domain",
            TimeError::ReArmTooEarly => "re-arm arrived inside the storm-guard window",
        };
        f.write_str(message)
    }
}

impl core::error::Error for TimeError {}
