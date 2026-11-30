// CEP:FILE: source/kernel/civ-proc/src/error.rs
// CEP:WHAT: Error enum for the process manager covering every failure mode of its public API.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every process-lifecycle and handle-isolation failure nameable at call sites and in proofs.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 52 bytes (IllegalTransition); no allocation.
// CEP:EVIDENCE: unit test test_proc_error_display in source/kernel/civ-proc/tests/process_tests.rs.
// CEP:SECURITY: Error variants leak no process-table internals beyond the failing identifier itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the process manager.

use core::fmt;

/// Every failure the process manager can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the process manager.
// CEP:WHY: One total error enum makes every lifecycle and isolation failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 52 bytes); no allocation.
// CEP:EVIDENCE: unit test test_proc_error_display in tests/process_tests.rs.
// CEP:SECURITY: Variants leak no table internals beyond the failing identifier (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProcError {
    /// Argument structurally invalid: zero-length backing store or zero handle salt.
    InvalidArgument,
    /// The process identifier's slot index is outside the table.
    InvalidPid,
    /// The process identifier's slot is not currently allocated.
    PidEmpty,
    /// The process identifier's generation does not match the slot's current generation: stale or forged.
    StalePid,
    /// The table has no free process slot.
    TableFull,
    /// The requested state transition is not legal from the current state.
    IllegalTransition,
    /// The named process holds no handle salt (terminated or destroyed processes carry none).
    NoSalt,
}

impl fmt::Display for ProcError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable lifecycle failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 52 bytes (IllegalTransition); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_proc_error_display in source/kernel/civ-proc/tests/process_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            ProcError::InvalidArgument => "invalid argument to process table",
            ProcError::InvalidPid => "process id slot index outside table",
            ProcError::PidEmpty => "process id slot is not allocated",
            ProcError::StalePid => "stale process id (generation mismatch)",
            ProcError::TableFull => "process table has no free slot",
            ProcError::IllegalTransition => "requested transition is illegal from current state",
            ProcError::NoSalt => "process holds no handle salt",
        };
        f.write_str(message)
    }
}

impl core::error::Error for ProcError {}
