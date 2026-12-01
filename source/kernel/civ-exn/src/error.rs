// CEP:FILE: source/kernel/civ-exn/src/error.rs
// CEP:WHAT: Error enum for the exception model covering every failure mode of its public API: structurally invalid backing stores, out-of-range exception vectors, page-fault context misuse, the fault-storm delivery limit, counter registry exhaustion, and reset of an unregistered thread token.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every classification, context, policy, and counter failure nameable at call sites and in proofs instead of a panic or a silent drop.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 47 bytes (VectorOutOfRange); no allocation.
// CEP:EVIDENCE: display assertions in test_fault_context_fail_closed in source/kernel/civ-exn/tests/exn_tests.rs.
// CEP:SECURITY: Error variants leak no exception-state internals beyond the failing token itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the exception model.

use core::fmt;

/// Every failure the exception model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the exception model.
// CEP:WHY: One total error enum makes every classification, context, policy, and counter failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 47 bytes); no allocation.
// CEP:EVIDENCE: display assertions in test_fault_context_fail_closed in tests/exn_tests.rs.
// CEP:SECURITY: Variants leak no exception-state internals beyond the failing token (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExnError {
    /// The counter backing stores are empty or of different lengths.
    InvalidArgument,
    /// The exception vector is outside the architectural 0..32 exception set.
    VectorOutOfRange,
    /// Page-fault information was attached to a non-page-fault vector.
    InvalidContext,
    /// The thread has reached the exception delivery limit (fault storm).
    TooManyFaults,
    /// The counter registry has no free slot for a new thread token.
    RegistryFull,
    /// The thread token is not registered in the counter registry.
    NotRegistered,
}

impl fmt::Display for ExnError {
    // CEP:ID: CS-a110
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable exception-model failures without heap formatting (standards 25.3.1 analog); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 47 bytes (VectorOutOfRange); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_fault_context_fail_closed in source/kernel/civ-exn/tests/exn_tests.rs.
    // CEP:SECURITY: Fixed strings leak no state (design.md CIV-REQ-009).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            ExnError::InvalidArgument => "invalid backing or argument for exception model",
            ExnError::VectorOutOfRange => "exception vector outside the architectural 0..32 set",
            ExnError::InvalidContext => "page-fault context attached to a non-page-fault vector",
            ExnError::TooManyFaults => "thread exceeded the exception delivery limit",
            ExnError::RegistryFull => "exception counter registry has no free slot",
            ExnError::NotRegistered => "thread token is not registered in the counter registry",
        };
        f.write_str(message)
    }
}

impl core::error::Error for ExnError {}
