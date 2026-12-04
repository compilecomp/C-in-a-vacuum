// CEP:FILE: source/kernel/civ-thread/src/error.rs
// CEP:WHAT: Error enum for the thread manager covering every failure mode of its public API.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every thread-lifecycle, stack, affinity, register-context, accounting, and thread-local-storage failure nameable at call sites and in proofs.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 50 bytes (IllegalTransition and ContextStale); no allocation.
// CEP:EVIDENCE: unit test test_accounting_and_error_display in source/kernel/civ-thread/tests/thread_resource_tests.rs.
// CEP:SECURITY: Error variants leak no thread-table internals beyond the failing identifier itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the thread manager.

use core::fmt;

/// Every failure the thread manager can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the thread manager.
// CEP:WHY: One total error enum makes every lifecycle, stack, affinity, register-context, accounting, and TLS failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 50 bytes); no allocation.
// CEP:EVIDENCE: unit test test_accounting_and_error_display in tests/thread_resource_tests.rs.
// CEP:SECURITY: Variants leak no table internals beyond the failing identifier (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ThreadError {
    /// Argument structurally invalid: zero-length backing store, backing store
    /// over the slot-index ceiling, zero owner process id, or zero affinity mask.
    InvalidArgument,
    /// Thread stack base is not 16-byte aligned.
    StackMisaligned,
    /// Thread stack size is zero or not a multiple of the page size.
    StackSizeInvalid,
    /// Thread stack base plus size is not representable in u64.
    StackOverflow,
    /// The thread object holds no stack (destroyed thread or never assigned).
    StackMissing,
    /// The thread table has no free slot.
    TableFull,
    /// The thread identifier's slot index is outside the table.
    InvalidTid,
    /// The thread identifier's slot is not currently allocated.
    TidEmpty,
    /// The thread identifier's generation does not match the slot's current generation: stale or forged.
    StaleTid,
    /// The requested state transition is not legal from the current state.
    IllegalTransition,
    /// The thread-local storage array is full and the key is not present.
    TlsFull,
    /// The requested thread-local key is not present.
    TlsKeyAbsent,
    /// Checked arithmetic on an accounting counter exceeded the u64 domain.
    AccountingOverflow,
    /// The register-context frame or XSAVE region has the wrong shape: a
    /// length that is not the fixed layout's, or a frame whose magic word
    /// is not the fixed tag (ticket CEP-92's wrong-frame-shape refusal).
    ContextShape,
    /// The register-context frame's base is not 16-byte aligned, so the
    /// embedded XSAVE region is not a legal FXSAVE/XSAVE destination
    /// (ticket CEP-92's alignment refusal).
    ContextMisaligned,
    /// The register-context frame's generation is not the slot's current
    /// context generation: a frame from an earlier save, another thread,
    /// or a forgery (ticket CEP-92's stale-frame generation refusal).
    ContextStale,
    /// The thread object holds no saved register context: a fresh thread,
    /// or one whose context was consumed by dispatch or scrubbed by exit
    /// or destroy; the deschedule edges refuse until a context is saved.
    ContextMissing,
}

impl fmt::Display for ThreadError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable thread-management failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 50 bytes (IllegalTransition and ContextStale); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_accounting_and_error_display in tests/thread_resource_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            ThreadError::InvalidArgument => "invalid argument to thread table",
            ThreadError::StackMisaligned => "thread stack base is not 16-byte aligned",
            ThreadError::StackSizeInvalid => "thread stack size is zero or not page-multiple",
            ThreadError::StackOverflow => "thread stack base plus size overflows u64",
            ThreadError::StackMissing => "thread object holds no stack",
            ThreadError::TableFull => "thread table has no free slot",
            ThreadError::InvalidTid => "thread id slot index outside table",
            ThreadError::TidEmpty => "thread id slot is not allocated",
            ThreadError::StaleTid => "stale thread id (generation mismatch)",
            ThreadError::IllegalTransition => "requested transition is illegal from current state",
            ThreadError::TlsFull => "thread-local storage array is full",
            ThreadError::TlsKeyAbsent => "thread-local key is not present",
            ThreadError::AccountingOverflow => "accounting counter arithmetic overflow",
            ThreadError::ContextShape => "register context frame or xsave region shape mismatch",
            ThreadError::ContextMisaligned => "register context frame is not 16-byte aligned",
            ThreadError::ContextStale => "stale register context frame (generation mismatch)",
            ThreadError::ContextMissing => "thread object holds no saved register context",
        };
        f.write_str(message)
    }
}

impl core::error::Error for ThreadError {}
