// CEP:FILE: source/kernel/civ-intr/src/line.rs
// CEP:WHAT: The IRQ line model (design.md 3.6): vector, opaque handler token, affinity mask, the Disabled-Enabled lifecycle state machine, recorded masking intent, the bounded nesting counter, the storm-rate window with its verdict, and the saturating event statistics fields.
// CEP:WHY: design.md 3.6 requires interrupt masking, acknowledgment state, nesting, affinity, statistics, and storm detection per registered interrupt source; one line state machine with typed refusal for every illegal path keeps the model provable before the hardware port (tickets CEP-110/CEP-111) binds it to real entries.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed IntrError instead of panicking; failed operations leave the line byte-identical; the event counters saturate instead of wrapping; no allocation, no I/O, no real handler dispatch.
// CEP:ASSUMES: Handler tokens are opaque nonzero u64 values standing in for real dispatch entries (real fn-pointer dispatch is ticket CEP-111); affinity masks are nonzero u64 bitmaps over CPU indices (CPU numbering is the port's scope); the measurement window is advanced by the caller (the timer that drives the cadence is the port's scope); the line is reachable only through the owning table's resolution path, so the crate-visible mutators run behind identifier validation.
// CEP:COST: enable, disable, enter, leave, advance_window, and the mutators are O(1) field operations; storm is one comparison; all saturating arithmetic is O(1); no allocation.
// CEP:EVIDENCE: unit tests test_line_lifecycle_and_nesting, test_storm_detection_window, and test_statistics_accounting in source/kernel/civ-intr/tests/intr_tests.rs; Kani harnesses proof_nesting_bound and proof_storm_verdict_total in src/proofs.rs.
// CEP:SECURITY: The line holds the interrupt-routing authority state (design.md 3.6, 1.2); handler tokens and affinity masks are untrusted inputs validated at construction, and every illegal lifecycle or nesting path fails closed.

//! The IRQ line model (design.md 3.6).
//!
//! An [`IrqLine`] is the caller-managed state of one registered interrupt
//! source. The line records which vector the source answers on, which
//! opaque handler token dispatches it (real dispatch is ticket CEP-111),
//! which CPUs the source is routed to (the affinity mask), whether the
//! line is armed (the lifecycle state machine), whether events are
//! suppressed (recorded masking intent), how deeply the handler is nested,
//! and the event statistics that drive storm detection.
//!
//! # Lifecycle state machine
//!
//! A fresh line is `Disabled`. `enable` moves it to `Enabled`, `disable`
//! moves it back; every other transition (double enable, double disable)
//! is refused with [`IntrError::IllegalTransition`] and leaves the state
//! unchanged.
//!
//! # Nesting bound
//!
//! `nesting_depth` counts active handler entries on the line. `enter`
//! increments it and is refused with [`IntrError::NestingOverflow`] at
//! `NESTING_BOUND`; `leave` decrements it and is refused with
//! [`IntrError::IllegalTransition`] at depth zero. The bound models the
//! kernel's interrupt-nesting discipline: without it, an interrupt storm
//! on one line could grow an unbounded handler stack.
//!
//! # Storm detection
//!
//! `window_events` counts delivered events in the current measurement
//! window. The window is caller-advanced: the port's timer calls
//! `advance_window` at its cadence, which resets the counter and counts
//! the window. The verdict is the pure comparison
//! `window_events >= STORM_THRESHOLD`; a storm verdict is a delivered
//! event (the event still happened) and the mitigation policy is the
//! caller's decision.

use crate::error::IntrError;

/// The maximum interrupt nesting depth modeled per line (design.md 3.6 interrupt nesting).
pub const NESTING_BOUND: u16 = 32;

/// Events within one measurement window that trip the storm verdict (design.md 3.6 interrupt storm detection).
pub const STORM_THRESHOLD: u64 = 1024;

/// The saturating increment applied to the event counters.
const EVENT_UNIT: u64 = 1;

/// The cleared counter value.
const COUNTER_EMPTY: u64 = 0;

/// The floor of the nesting counter.
const DEPTH_FLOOR: u16 = 0;

/// The registration request for one interrupt line.
///
/// The fields are untrusted input; [`crate::table::IrqTable::register`]
/// validates them and either accepts the configuration whole or refuses
/// with a typed error.
// CEP:WHAT: The line registration request: requested vector, handler token, affinity mask, and the deferred flag.
// CEP:WHY: design.md 3.6 interrupt registration carries routing (vector, affinity), dispatch identity (handler token), and delivery policy (deferred work); one plain data struct marks the untrusted boundary and keeps the validation in one gated place.
// CEP:STATUS: complete
// CEP:FAILURE: none; the struct is inert data. Every field is validated by the register path.
// CEP:ASSUMES: The vector field names a vector from the owning table's allocator (None asks for the lowest free); the handler token and affinity mask are untrusted.
// CEP:COST: O(1) copy; Copy-sized.
// CEP:EVIDENCE: unit test test_table_registration_paths.
// CEP:SECURITY: Untrusted registration input fails closed at register.
#[derive(Copy, Clone, Debug)]
pub struct LineConfig {
    /// The requested vector; `None` asks the table to allocate the lowest free vector.
    pub vector: Option<u8>,
    /// The opaque handler token naming the dispatch entry (nonzero; real dispatch is ticket CEP-111).
    pub handler_token: u64,
    /// The CPU affinity mask for routing (nonzero).
    pub affinity: u64,
    /// Whether raised events on this line enqueue deferred work items.
    pub deferred: bool,
}

/// The delivery classification of one raised event.
// CEP:WHAT: The outcome of raising one event on a line: delivered, delivered with the storm verdict tripped, or suppressed and counted as a masked drop.
// CEP:WHY: design.md 3.6 interrupt acknowledgment and storm detection need the raise path to report what the accounting did; a closed enum keeps the outcome total and nameable for the caller's mitigation policy.
// CEP:STATUS: complete
// CEP:FAILURE: none; the enum is total over the three outcomes.
// CEP:ASSUMES: A storm verdict is still a delivered event; suppression covers masked and not-yet-enabled lines.
// CEP:COST: O(1) construction and copy.
// CEP:EVIDENCE: unit tests test_storm_detection_window, test_affinity_mask_intent, and test_deferred_work_ring.
// CEP:SECURITY: Leaks the delivery classification only, no handler state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RaiseOutcome {
    /// The event was accounted and delivered; the storm verdict is false.
    Delivered,
    /// The event was accounted and delivered; the storm verdict is now true.
    Stormed,
    /// The event was suppressed (the line is masked or not enabled) and counted as a masked drop.
    Masked,
}

/// The state of one registered interrupt source.
///
/// The fields are crate-visible to the owning table and the proof
/// harnesses; every mutation goes through the methods below, and the
/// public surface for reading one is the snapshot
/// [`crate::stats::LineStats`] returned by
/// [`crate::table::IrqTable::lookup`].
// CEP:WHAT: The IRQ line state: identity, lifecycle, masking intent, nesting counter, storm window, and saturating statistics.
// CEP:WHY: design.md 3.6 requires per-line masking, nesting, affinity, statistics, and storm detection; one flat state machine with typed refusals is the smallest model that carries all of them provably.
// CEP:STATUS: complete
// CEP:FAILURE: Every mutator either succeeds atomically or returns a typed error with the state byte-identical; the counters saturate instead of wrapping.
// CEP:ASSUMES: The line lives inside one table slot and is reachable only through the table's identifier resolution; the handler token is opaque; the window cadence is caller-driven.
// CEP:COST: O(1) for every method; Copy-sized flat state, no allocation.
// CEP:EVIDENCE: unit tests test_line_lifecycle_and_nesting, test_storm_detection_window, test_affinity_mask_intent, and test_statistics_accounting; Kani harnesses proof_nesting_bound and proof_storm_verdict_total.
// CEP:SECURITY: The nesting bound and the lifecycle predicate are the line's fail-closed authorities; no public path can bypass either.
#[derive(Copy, Clone, Debug)]
pub struct IrqLine {
    /// The vector this line answers on.
    pub(crate) vector: u8,
    /// The opaque handler token (nonzero; dispatch is ticket CEP-111).
    pub(crate) handler_token: u64,
    /// The CPU affinity mask (nonzero).
    pub(crate) affinity: u64,
    /// Lifecycle state: false is Disabled, true is Enabled.
    pub(crate) enabled: bool,
    /// Recorded masking intent (design.md 3.6 interrupt masking; the APIC mask bit is ticket CEP-110).
    pub(crate) masked: bool,
    /// Whether raised events enqueue deferred work.
    pub(crate) deferred: bool,
    /// Active handler entries on this line.
    pub(crate) nesting_depth: u16,
    /// Delivered events in the current measurement window.
    pub(crate) window_events: u64,
    /// Measurement windows advanced since registration.
    pub(crate) windows: u64,
    /// Delivered events since registration (saturating).
    pub(crate) events_total: u64,
    /// Events suppressed because the line was masked or not enabled (saturating).
    pub(crate) masked_drops: u64,
}

impl IrqLine {
    /// Builds a line in the Disabled state with zeroed counters.
    ///
    /// Zero handler tokens and zero affinity masks are refused with
    /// [`IntrError::InvalidArgument`]: a zero token would name no dispatch
    /// entry and a zero mask would route the line to no CPU.
    // CEP:WHAT: Constructs a line, validating the nonzero handler token and affinity mask.
    // CEP:WHY: design.md 3.6 interrupt routing and dispatch identity are mandatory per line; refusing the zero values at construction is the fail-closed gate that keeps every later resolution meaningful.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a zero handler token or a zero affinity mask; no line exists on error.
    // CEP:ASSUMES: The vector is the number the owning table claimed from its allocator; the token and mask are untrusted.
    // CEP:COST: O(1); two checks and one flat initialization.
    // CEP:EVIDENCE: unit test test_table_registration_paths.
    // CEP:SECURITY: Zero tokens and masks would silently disable dispatch and routing; both are refused here.
    pub(crate) fn new(
        vector: u8,
        handler_token: u64,
        affinity: u64,
        deferred: bool,
    ) -> Result<Self, IntrError> {
        if handler_token == 0 {
            return Err(IntrError::InvalidArgument);
        }
        if affinity == 0 {
            return Err(IntrError::InvalidArgument);
        }
        Ok(Self {
            vector,
            handler_token,
            affinity,
            enabled: false,
            masked: false,
            deferred,
            nesting_depth: 0,
            window_events: 0,
            windows: 0,
            events_total: 0,
            masked_drops: 0,
        })
    }

    /// The active handler-entry count.
    // CEP:WHAT: Reports the nesting depth.
    // CEP:WHY: The nesting-bound harness and the tests compare the depth against a shadow; the snapshot also carries it, but the line-level harness needs the direct read.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The depth is maintained by enter and leave only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: Kani harness proof_nesting_bound; unit test test_line_lifecycle_and_nesting.
    // CEP:SECURITY: Leaks the depth only.
    pub(crate) fn nesting_depth(&self) -> u16 {
        self.nesting_depth
    }

    /// The all-zero line used to initialize unallocated table slots.
    // CEP:WHAT: Produces the inert zero line for backing-store initialization.
    // CEP:WHY: Table slots are caller-provided memory; the empty state must be constructible in one place so no stale entry can surface as a live line.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total construction.
    // CEP:ASSUMES: The empty line is unreachable through every identifier-resolution path (the slot is unallocated).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests test_line_id_fail_closed_generation and test_table_registration_paths.
    // CEP:SECURITY: The zero token and mask guarantee the empty line is structurally invalid if ever resolved.
    pub(crate) fn empty() -> Self {
        Self {
            vector: 0,
            handler_token: 0,
            affinity: 0,
            enabled: false,
            masked: false,
            deferred: false,
            nesting_depth: 0,
            window_events: 0,
            windows: 0,
            events_total: 0,
            masked_drops: 0,
        }
    }

    /// Moves the line from Disabled to Enabled.
    // CEP:WHAT: Applies the enable transition, refusing every illegal source state.
    // CEP:WHY: design.md 3.6 requires a two-state line lifecycle; a typed refusal on the illegal arm keeps the state machine the sole authority (standards 23.6 analog).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns IllegalTransition when the line is already Enabled; the state is unchanged on that path.
    // CEP:ASSUMES: The lifecycle predicate is the sole transition authority.
    // CEP:COST: O(1); one check and one bit write.
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting.
    // CEP:SECURITY: The predicate cannot be bypassed through the public surface.
    pub(crate) fn enable(&mut self) -> Result<(), IntrError> {
        if self.enabled {
            return Err(IntrError::IllegalTransition);
        }
        self.enabled = true;
        Ok(())
    }

    /// Moves the line from Enabled back to Disabled.
    // CEP:WHAT: Applies the disable transition, refusing every illegal source state.
    // CEP:WHY: The reverse edge of the two-state lifecycle; refusing a double disable keeps the accounting of suppression meaningful (a disabled line drops events).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns IllegalTransition when the line is already Disabled; the state is unchanged on that path.
    // CEP:ASSUMES: The lifecycle predicate is the sole transition authority.
    // CEP:COST: O(1); one check and one bit write.
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting.
    // CEP:SECURITY: The predicate cannot be bypassed through the public surface.
    pub(crate) fn disable(&mut self) -> Result<(), IntrError> {
        if !self.enabled {
            return Err(IntrError::IllegalTransition);
        }
        self.enabled = false;
        Ok(())
    }

    /// Records the masking intent; the APIC mask bit is the port's scope (ticket CEP-110).
    // CEP:WHAT: Sets or clears the recorded masking intent bit.
    // CEP:WHY: design.md 3.6 interrupt masking must be modeled as intent because the actual hardware mask lives in the local APIC (ticket CEP-110); recording it here keeps the event-suppression policy and the accounting in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the intent bit is free to change in either direction.
    // CEP:ASSUMES: The port applies the real APIC masking; this model only decides delivery suppression.
    // CEP:COST: O(1); one bit write.
    // CEP:EVIDENCE: unit test test_affinity_mask_intent.
    // CEP:SECURITY: Intent-only masking is a declared model boundary, not a silent assumption.
    pub(crate) fn set_masked(&mut self, masked: bool) {
        self.masked = masked;
    }

    /// Re-routes the line to a new nonzero affinity mask.
    // CEP:WHAT: Stores a new affinity mask after the nonzero check.
    // CEP:WHY: design.md 3.6 interrupt affinity; a zero mask would route the line to no CPU and is the one invalid value for a u64 bitmap.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a zero mask; the routing is unchanged on that path.
    // CEP:ASSUMES: The mask is an untrusted u64 bitmap over CPU indices.
    // CEP:COST: O(1); one check and one field write.
    // CEP:EVIDENCE: unit test test_affinity_mask_intent.
    // CEP:SECURITY: Untrusted mask input fails closed.
    pub(crate) fn set_affinity(&mut self, affinity: u64) -> Result<(), IntrError> {
        if affinity == 0 {
            return Err(IntrError::InvalidArgument);
        }
        self.affinity = affinity;
        Ok(())
    }

    /// Enters one nesting level, refusing the increment at `NESTING_BOUND`.
    // CEP:WHAT: Increments the nesting depth, refusing at the configured bound with a transactional error.
    // CEP:WHY: design.md 3.6 interrupt nesting needs a bound so a line under a storm cannot grow an unbounded handler stack; refusing the increment at the bound is the model of the kernel's nesting discipline.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NestingOverflow exactly when the depth is already NESTING_BOUND; the depth is unchanged on that path.
    // CEP:ASSUMES: enter is called once per handler entry and leave once per exit by the dispatch port (ticket CEP-111).
    // CEP:COST: O(1); one comparison and one increment (guarded, so the u16 cannot overflow).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting; Kani harness proof_nesting_bound.
    // CEP:SECURITY: The bound is a fail-closed authority; the Kani harness proves the depth can never exceed it.
    pub(crate) fn enter(&mut self) -> Result<(), IntrError> {
        if self.nesting_depth >= NESTING_BOUND {
            return Err(IntrError::NestingOverflow);
        }
        self.nesting_depth += 1;
        Ok(())
    }

    /// Leaves one nesting level, refusing the decrement at depth zero.
    // CEP:WHAT: Decrements the nesting depth, refusing at the floor with a transactional error.
    // CEP:WHY: A leave without a matching enter is a dispatch bug; refusing it keeps the counter's meaning (active handler entries) exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns IllegalTransition exactly when the depth is already zero; the depth is unchanged on that path.
    // CEP:ASSUMES: enter and leave are paired by the dispatch port (ticket CEP-111).
    // CEP:COST: O(1); one comparison and one decrement (guarded, so the u16 cannot underflow).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting; Kani harness proof_nesting_bound.
    // CEP:SECURITY: The floor refusal keeps the pairing invariant observable instead of silent.
    pub(crate) fn leave(&mut self) -> Result<(), IntrError> {
        if self.nesting_depth == DEPTH_FLOOR {
            return Err(IntrError::IllegalTransition);
        }
        self.nesting_depth -= 1;
        Ok(())
    }

    /// The storm verdict: at least `STORM_THRESHOLD` events in the current window.
    // CEP:ID: CS-a98
    // CEP:WHAT: The pure storm verdict over the window counter.
    // CEP:WHY: design.md 3.6 interrupt storm detection is a threshold decision over a rate; making it a pure function of the recorded window state keeps the verdict total, reproducible, and separable from the mitigation policy (the caller's decision).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every window counter value, no panic on any state.
    // CEP:ASSUMES: window_events counts only delivered events in the current caller-advanced window.
    // CEP:COST: O(1); one u64 comparison.
    // CEP:EVIDENCE: unit test test_storm_detection_window; Kani harness proof_storm_verdict_total.
    // CEP:SECURITY: The verdict leaks only the threshold decision, which the mitigation policy is entitled to.
    pub(crate) fn storm(&self) -> bool {
        self.window_events >= STORM_THRESHOLD
    }

    /// Closes the current measurement window and counts it.
    // CEP:WHAT: Resets the window counter and advances the window count.
    // CEP:WHY: design.md 3.6 storm detection is a rate over a window; the caller (the port's timer, ticket CEP-110) advances the window at its cadence and this is the only reset point, so the rate semantics stay explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the reset is total and the window count saturates.
    // CEP:ASSUMES: The caller advances the window at a fixed cadence; the model does not hold a clock.
    // CEP:COST: O(1); one reset and one saturating increment.
    // CEP:EVIDENCE: unit test test_storm_detection_window.
    // CEP:SECURITY: Leaks the window count only.
    pub(crate) fn advance_window(&mut self) {
        self.window_events = COUNTER_EMPTY;
        self.windows = self.windows.saturating_add(EVENT_UNIT);
    }

    /// Accounts one delivered event: the window and the total saturate.
    // CEP:WHAT: Increments the window and total event counters with saturating adds.
    // CEP:WHY: design.md 3.6 interrupt statistics must never wrap silently; saturation is the bounded-failure answer for a counter that can only grow.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; saturating arithmetic has no panic path and no wrap.
    // CEP:ASSUMES: Called exactly once per delivered event by the raise path.
    // CEP:COST: O(1); two saturating adds.
    // CEP:EVIDENCE: unit test test_statistics_accounting; Kani harness proof_storm_verdict_total.
    // CEP:SECURITY: Counter saturation is the declared bound for unbounded event counts.
    pub(crate) fn record_delivery(&mut self) {
        self.window_events = self.window_events.saturating_add(EVENT_UNIT);
        self.events_total = self.events_total.saturating_add(EVENT_UNIT);
    }

    /// Accounts one suppressed event (masked or not enabled) as a masked drop.
    // CEP:WHAT: Increments the masked-drop counter with a saturating add.
    // CEP:WHY: design.md 3.6 interrupt statistics must count the events that never reached a handler; a silent drop would hide both masking mistakes and enable-state bugs.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; saturating arithmetic has no panic path and no wrap.
    // CEP:ASSUMES: Called exactly once per suppressed event by the raise path.
    // CEP:COST: O(1); one saturating add.
    // CEP:EVIDENCE: unit test test_affinity_mask_intent and test_statistics_accounting.
    // CEP:SECURITY: Drops are observable, never silent.
    pub(crate) fn record_masked_drop(&mut self) {
        self.masked_drops = self.masked_drops.saturating_add(EVENT_UNIT);
    }

    /// Proof-only state witness: seeds the window counter directly.
    ///
    /// `cfg(kani)` excludes this from every shipped and tested image; the
    /// storm-verdict totality harness uses it to reach window states that
    /// the public path reaches only through bounded event sequences.
    // CEP:WHAT: Seeds the window counter to an arbitrary value for the Kani totality harness.
    // CEP:WHY: The storm verdict must be proven total over the whole u64 window space; a bounded sequence of raises cannot cover it, so the harness needs a declared state witness (the civ-proc pub(crate) slots precedent).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a single field write.
    // CEP:ASSUMES: Exists only under cfg(kani); the public surface reaches the same states through bounded event sequences only.
    // CEP:COST: proof-time only.
    // CEP:EVIDENCE: Kani harness proof_storm_verdict_total.
    // CEP:SECURITY: Not compiled into any kernel or test image.
    #[cfg(kani)]
    pub(crate) fn proof_seed_window(&mut self, events: u64) {
        self.window_events = events;
    }
}
