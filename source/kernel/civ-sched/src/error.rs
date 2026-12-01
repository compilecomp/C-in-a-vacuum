// CEP:FILE: source/kernel/civ-sched/src/error.rs
// CEP:WHAT: Error enum for the scheduler queue model covering every failure mode of its public API: construction validation, level bounds, ring capacity, queue uniqueness, queue membership, and boost capacity.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every enqueue, level query, demotion, and boost failure nameable at call sites and in proofs instead of a panic or a silent drop.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 57 bytes (BoostOverflow); no allocation.
// CEP:EVIDENCE: display assertions in test_fresh_queue_empty_and_backing_validated in source/kernel/civ-sched/tests/sched_tests.rs.
// CEP:SECURITY: Error variants leak no queue internals beyond the failing thread identifier itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the scheduler queue model.

use core::fmt;

/// Every failure the scheduler queue model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the scheduler queue model.
// CEP:WHY: One total error enum makes every queue, level, demotion, and boost failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 57 bytes); no allocation.
// CEP:EVIDENCE: display assertions in test_fresh_queue_empty_and_backing_validated in tests/sched_tests.rs.
// CEP:SECURITY: Variants leak no queue internals beyond the failing identifier (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SchedError {
    /// The backing store length is not exactly the run queue slot count.
    InvalidArgument,
    /// The level index is outside 0..PRIORITY_LEVELS.
    LevelOutOfRange,
    /// The target level's ring already holds CAPACITY_PER_LEVEL threads.
    LevelFull,
    /// The thread identifier is already queued in some level.
    DuplicateThread,
    /// The thread identifier is not queued in any level.
    NotQueued,
    /// The runnable population exceeds the level-zero capacity, so a global boost cannot land in level zero.
    BoostOverflow,
}

impl fmt::Display for SchedError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable scheduling failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 57 bytes (BoostOverflow); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_fresh_queue_empty_and_backing_validated in source/kernel/civ-sched/tests/sched_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            SchedError::InvalidArgument => "invalid backing store size for run queue",
            SchedError::LevelOutOfRange => "priority level index outside the configured levels",
            SchedError::LevelFull => "priority level ring has no free slot",
            SchedError::DuplicateThread => "thread id is already queued",
            SchedError::NotQueued => "thread id is not queued",
            SchedError::BoostOverflow => {
                "runnable population exceeds the level-zero boost capacity"
            }
        };
        f.write_str(message)
    }
}

impl core::error::Error for SchedError {}
