// CEP:FILE: source/kernel/civ-time/src/policy.rs
// CEP:WHAT: The clock policy: pure decision helpers for the scheduler integration, namely the preemption-timer slice per scheduler priority level (design.md 3.4) and the re-arm storm guard with its typed-error classification.
// CEP:WHY: design.md 3.4 requires the scheduler tick source and preemption; deciding how long the dispatcher may run before the next timer check, and whether a re-arm request is timer spam, are policy questions that must be pure, total functions shared by the dispatcher and its proofs instead of re-derived at every call site (CIV-REQ-004/005).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every method returns a value or a typed error (TimeError); the decision helpers are total over their input domains and never panic.
// CEP:ASSUMES: Scheduler priority levels number POLICY_LEVELS (the integration constant matching the scheduler's level count, design.md 3.4); the storm-guard window is a nonzero tick count supplied at construction; arrivals are ticks in the caller's tick space.
// CEP:COST: O(1) per decision; at most one shift, one max, one wrapping subtraction, and two comparisons; no allocation.
// CEP:EVIDENCE: unit tests in source/kernel/civ-time/tests/time_tests.rs.
// CEP:SECURITY: Policy decisions are pure functions of their arguments (design.md CIV-REQ-009); untrusted level input fails closed.

//! Scheduler-facing clock policy decisions.

use crate::error::TimeError;
use crate::mono::HALF_DOMAIN;

/// The scheduler priority level count the policy serves (design.md 3.4
/// integration constant; matches the scheduler's configured levels).
// CEP:WHAT: The priority level count of the policy.
// CEP:WHY: The slice table is indexed by scheduler level; naming the count keeps the out-of-range classification exact and the integration contract with the scheduler explicit (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The scheduler's PRIORITY_LEVELS is 16 at this increment; a scheduler change revises this constant in the same commit.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: level-bounds assertions in test_clock_policy_decisions.
pub const POLICY_LEVELS: u8 = 16;

/// The timer-check slice granted to the highest scheduler priority, in
/// ticks.
// CEP:WHAT: The base slice constant of the deadline-slice table.
// CEP:WHY: The per-level slice is a geometric decay from one named base (SLICE_BASE >> level, clamped at SLICE_MIN); the base is the tunable of the measured selection, not a scattered literal (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: One tick is one timer interrupt period; the base 16 is the declared candidate baseline, revisable by the measured selection (design.md 3.4 mandate).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: slice-table assertions in test_clock_policy_decisions.
pub const SLICE_BASE: u16 = 16;

/// The floor of the timer-check slice decay, in ticks.
// CEP:WHAT: The minimum slice constant of the deadline-slice table.
// CEP:WHY: The geometric decay saturates at one tick so no priority level loses timer service entirely; a named floor keeps the clamp explicit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A one-tick floor means every level checks the timer wheel at least once per tick.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: floor assertions in test_clock_policy_decisions.
pub const SLICE_MIN: u16 = 1;

/// The pure clock policy: the storm-guard window plus the decision
/// helpers the dispatcher calls between timer checks.
///
/// The policy holds no timer state and no time source; it consumes the
/// caller's tick stamps and level indices and returns decisions.
// CEP:WHAT: The clock policy structure over one storm-guard window constant.
// CEP:WHY: design.md 3.4's integration needs a single decision point the dispatcher, the tests, and the proofs share; a unit-state struct keeps the window validated once at construction instead of re-validated per call (CIV-REQ-005).
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure itself fails only through the typed errors of its methods.
// CEP:ASSUMES: The window is in ticks of the caller's timer interrupt; the policy is stateless between calls (pure decisions).
// CEP:COST: O(1) per method; one u16 of state.
// CEP:EVIDENCE: decision tests in tests/time_tests.rs.
// CEP:SECURITY: Pure functions of their arguments; a forged window or level fails closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClockPolicy {
    rearm_window: u16,
}

impl ClockPolicy {
    /// Builds a policy with one storm-guard window, in ticks.
    ///
    /// A zero window is rejected: it would classify every re-arm,
    /// including the legitimate same-tick one, as spam, which is a
    /// configuration error, not a policy.
    // CEP:WHAT: Validates and constructs the clock policy.
    // CEP:WHY: One construction-time validation of the window keeps every too_early and classify_rearm call free of re-validation branches (CIV-REQ-005); the zero-window rejection is the fail-closed guard for the nonsense configuration.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::InvalidArgument for a zero window; no state exists on error.
    // CEP:ASSUMES: The window is a nonzero tick count; the caller owns the choice.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: construction assertions in test_clock_policy_decisions.
    // CEP:SECURITY: Untrusted window input fails closed with a typed error.
    pub fn new(rearm_window: u16) -> Result<Self, TimeError> {
        if rearm_window == 0 {
            return Err(TimeError::InvalidArgument);
        }
        Ok(Self { rearm_window })
    }

    /// The storm-guard window, in ticks.
    // CEP:WHAT: Returns the configured re-arm storm window.
    // CEP:WHY: Diagnostics and integration checks read back the configuration; the accessor is the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: read-back assertions in test_clock_policy_decisions.
    #[inline]
    pub const fn rearm_window(&self) -> u16 {
        self.rearm_window
    }

    /// The timer-check slice the scheduler grants a priority level
    /// before the next timer check, in ticks.
    ///
    /// The slice is `SLICE_BASE >> level` clamped at `SLICE_MIN`: the
    /// highest level runs at most `SLICE_BASE` ticks before the wheel is
    /// checked, each lower level halves the slice, and no level drops
    /// below `SLICE_MIN`. The dispatcher caps the granted slice by the
    /// ticks remaining to the wheel's next deadline
    /// (`min(slice, next_deadline - current_tick)`, the caller's min).
    // CEP:ID: CS-a119
    // CEP:WHAT: Computes the timer-check slice for one scheduler priority level, fail-closed on out-of-range levels.
    // CEP:WHY: design.md 3.4 preemption and the tick-source integration: the quantum between timer checks must be a closed-form function of the priority level so the dispatcher, its tests, and its proofs share one table; an untrusted level fails closed instead of buying a longer slice (CIV-REQ-004).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::LevelOutOfRange when level >= POLICY_LEVELS; no state is touched.
    // CEP:ASSUMES: The level argument is untrusted (any u8); the shift is safe because the bounds check precedes it (level <= POLICY_LEVELS - 1 < 16, the u16 shift width).
    // CEP:COST: O(1); one bounds check, one shift, one clamp; no allocation, no locks.
    // CEP:EVIDENCE: cargo test -p civ-time test_clock_policy_decisions (the full 16-entry table and both rejection cases).
    // CEP:SECURITY: A forged level index fails closed with a typed error, so invalid input cannot extend a running slice.
    pub fn deadline_slice_for_prio(&self, level: u8) -> Result<u16, TimeError> {
        let index = usize::from(level);
        if index >= usize::from(POLICY_LEVELS) {
            return Err(TimeError::LevelOutOfRange);
        }
        let shifted = SLICE_BASE >> index;
        Ok(shifted.max(SLICE_MIN))
    }

    /// True when a re-arm arrival is inside the storm-guard window of
    /// the previous arrival for the same timer.
    ///
    /// The window test is the modular forward distance from the
    /// previous arrival to the new one, below both the configured
    /// window and half the u64 domain (the MonotonicTime wrap-safety
    /// class): a same-tick re-arm (distance zero) is spam, an arrival
    /// after a wrap is measured across the wrap, and an arrival that is
    /// before the previous one (distance at or above half the domain)
    /// is late, not early.
    // CEP:WHAT: Decides whether one re-arm arrival is inside the storm window of the previous arrival.
    // CEP:WHY: design.md 3.6 lists interrupt storm detection and timer spam is its timer-subsystem analog; the guard must be a pure total decision with the wrap-safety argument of the monotonic model stated once (CIV-REQ-004/005).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all (u64, u64) pairs.
    // CEP:ASSUMES: previous_arrival and arrival are tick stamps in the caller's tick space; the window is the construction-time constant.
    // CEP:COST: O(1); one wrapping subtraction and two comparisons.
    // CEP:EVIDENCE: window-boundary assertions in test_clock_policy_decisions.
    // CEP:SECURITY: Pure function of its arguments (CIV-REQ-009).
    pub fn too_early(&self, previous_arrival: u64, arrival: u64) -> bool {
        let forward = arrival.wrapping_sub(previous_arrival);
        forward < HALF_DOMAIN && forward < u64::from(self.rearm_window)
    }

    /// Classifies one re-arm request: typed error when the arrival is
    /// inside the storm window, success otherwise.
    ///
    /// This is the decision the kernel timer path turns into the
    /// bounded re-arm rate: re-arming the same timer identifier within
    /// the window fails with `TimeError::ReArmTooEarly`.
    // CEP:ID: CS-a120
    // CEP:WHAT: Maps the too_early decision onto the typed error channel for one re-arm request.
    // CEP:WHY: design.md 2.3 and 3.6 need the timer spam guard as a typed failure at the kernel boundary, not a boolean the caller re-classifies ad hoc; one classification function keeps the error contract single-sourced and testable (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::ReArmTooEarly exactly when too_early(previous_arrival, arrival) holds; success otherwise; no state is touched.
    // CEP:ASSUMES: previous_arrival is the last accepted re-arm tick of the same timer identifier (the caller's bookkeeping); arrivals are untrusted.
    // CEP:COST: O(1); one delegated comparison.
    // CEP:EVIDENCE: cargo test -p civ-time test_clock_policy_decisions (acceptance, rejection, and the wrap-distance case).
    // CEP:SECURITY: Untrusted arrival input can only be rejected, never accepted inside the window.
    pub fn classify_rearm(&self, previous_arrival: u64, arrival: u64) -> Result<(), TimeError> {
        if self.too_early(previous_arrival, arrival) {
            return Err(TimeError::ReArmTooEarly);
        }
        Ok(())
    }
}
