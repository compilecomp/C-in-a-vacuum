// CEP:FILE: source/kernel/civ-intr/src/stats.rs
// CEP:WHAT: The read-only per-line statistics snapshot: line identity (vector, handler token, affinity), lifecycle and intent bits, nesting depth, the storm verdict, and the four saturating counters (window events, windows, delivered events, masked drops).
// CEP:WHY: design.md 3.6 requires interrupt statistics as a per-line accounting surface; one plain Copy snapshot keeps the accounting read-only (no accessor can mutate line state), total, and cheap to expose across the table's identifier boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; the snapshot is a pure copy of existing state with no failure path.
// CEP:ASSUMES: The snapshot is built only from a resolved live line (the table resolves the identifier first); counters are saturating by construction (line.rs), so the snapshot values are the saturated truths.
// CEP:COST: O(1); one flat Copy-sized struct build.
// CEP:EVIDENCE: unit tests test_statistics_accounting and test_storm_detection_window in source/kernel/civ-intr/tests/intr_tests.rs.
// CEP:SECURITY: The snapshot leaks exactly the statistics and routing identity the caller is entitled to after resolving the line; no handler internals exist in the model (the token is opaque).

//! Read-only interrupt statistics (design.md 3.6).

use crate::line::IrqLine;

/// The statistics and identity snapshot of one live interrupt line.
///
/// Built by [`crate::table::IrqTable::lookup`]; the fields are read-only
/// copies of the line's state, so no statistics consumer can mutate the
/// line through them.
// CEP:WHAT: The per-line statistics snapshot struct.
// CEP:WHY: design.md 3.6 interrupt statistics needs a read-only accounting surface; a Copy struct with public fields and no mutators is the minimal such surface over no_std.
// CEP:STATUS: complete
// CEP:FAILURE: none; inert copied data.
// CEP:ASSUMES: Produced only by the table's lookup path after identifier resolution.
// CEP:COST: O(1) construction; Copy.
// CEP:EVIDENCE: unit tests test_statistics_accounting, test_storm_detection_window, test_affinity_mask_intent.
// CEP:SECURITY: Read-only by construction; the snapshot carries no authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineStats {
    /// The vector this line answers on.
    pub vector: u8,
    /// The opaque handler token naming the dispatch entry.
    pub handler_token: u64,
    /// The CPU affinity mask the line is routed to.
    pub affinity: u64,
    /// True when the line is in the Enabled lifecycle state.
    pub enabled: bool,
    /// True when the recorded masking intent is set (the APIC mask bit is ticket CEP-110).
    pub masked: bool,
    /// True when raised events enqueue deferred work items.
    pub deferred: bool,
    /// Active handler entries on this line.
    pub nesting_depth: u16,
    /// The storm verdict: at least STORM_THRESHOLD events in the current window.
    pub storm: bool,
    /// Delivered events in the current measurement window (saturating).
    pub window_events: u64,
    /// Measurement windows advanced since registration (saturating).
    pub windows: u64,
    /// Delivered events since registration (saturating).
    pub events_total: u64,
    /// Events suppressed because the line was masked or not enabled (saturating).
    pub masked_drops: u64,
}

impl LineStats {
    /// Copies one line's state into the snapshot.
    // CEP:WHAT: Builds the snapshot from a live line.
    // CEP:WHY: One construction point keeps the snapshot exactly in step with the line fields; the storm verdict is computed here so the snapshot and the line can never disagree.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a pure copy plus one pure verdict evaluation.
    // CEP:ASSUMES: The line is resolved and live.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests test_statistics_accounting and test_storm_detection_window.
    // CEP:SECURITY: Copies only; no line state is exposed mutably.
    pub(crate) fn of(line: &IrqLine) -> Self {
        Self {
            vector: line.vector,
            handler_token: line.handler_token,
            affinity: line.affinity,
            enabled: line.enabled,
            masked: line.masked,
            deferred: line.deferred,
            nesting_depth: line.nesting_depth(),
            storm: line.storm(),
            window_events: line.window_events,
            windows: line.windows,
            events_total: line.events_total,
            masked_drops: line.masked_drops,
        }
    }
}
