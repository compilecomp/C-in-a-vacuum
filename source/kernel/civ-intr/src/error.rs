// CEP:FILE: source/kernel/civ-intr/src/error.rs
// CEP:WHAT: The closed error taxonomy of the interrupt subsystem: vector-space refusals (reserved, in use, not allocated, exhausted), line-table identifier classification (out of range, empty slot, stale generation), lifecycle and nesting refusals, and deferred-ring exhaustion.
// CEP:WHY: design.md 3.6 and standards Law 6 require every failure of the interrupt model to be nameable and bounded; one total enum lets call sites, tests, and Kani harnesses classify every refusal without panic paths or silent fallbacks.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants and new failure modes require a new variant plus a registry update (design.md 0.3 completeness rule).
// CEP:COST: O(1) construction; Display is O(message length), longest message 49 bytes (IllegalTransition); no allocation.
// CEP:EVIDENCE: unit test test_error_display_and_constants in source/kernel/civ-intr/tests/intr_tests.rs.
// CEP:SECURITY: Error variants leak no line-table internals beyond the failing identifier itself; messages are fixed strings.

//! Failure modes of the interrupt subsystem.

use core::fmt;

/// Every failure the interrupt model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: a new failure mode requires a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:WHAT: The closed error taxonomy of the interrupt subsystem.
// CEP:WHY: One total error enum makes every vector, identifier, lifecycle, nesting, and deferred-ring failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 49 bytes); no allocation.
// CEP:EVIDENCE: unit test test_error_display_and_constants in tests/intr_tests.rs.
// CEP:SECURITY: Variants leak no table internals beyond the failing identifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntrError {
    /// Structurally invalid argument: zero handler token, zero affinity mask, or a zero-length backing store.
    InvalidArgument,
    /// The interrupt vector lies in a reserved range (below `RESERVED_LOW` or the syscall vector).
    VectorReserved,
    /// The interrupt vector is already allocated.
    VectorInUse,
    /// The interrupt vector is not allocated (for example a double free).
    VectorNotAllocated,
    /// The 256-vector space has no free allocatable vector.
    VectorExhausted,
    /// The interrupt line table has no free slot.
    TableFull,
    /// The line identifier's slot index is outside the table.
    LineIdInvalid,
    /// The line identifier's slot is not currently allocated.
    LineIdEmpty,
    /// The line identifier's generation does not match the slot's current generation: stale or forged.
    StaleLineId,
    /// The requested state transition is not legal from the current state.
    IllegalTransition,
    /// The interrupt nesting depth is at the configured bound.
    NestingOverflow,
    /// The deferred work ring has no free slot.
    DeferredFull,
}

impl fmt::Display for IntrError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable interrupt failures without heap formatting (standards Law 1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 49 bytes (IllegalTransition); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_error_display_and_constants in source/kernel/civ-intr/tests/intr_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            IntrError::InvalidArgument => "invalid argument to interrupt subsystem",
            IntrError::VectorReserved => "interrupt vector lies in a reserved range",
            IntrError::VectorInUse => "interrupt vector is already allocated",
            IntrError::VectorNotAllocated => "interrupt vector is not allocated",
            IntrError::VectorExhausted => "no free interrupt vector in the vector space",
            IntrError::TableFull => "interrupt line table has no free slot",
            IntrError::LineIdInvalid => "line id slot index outside the table",
            IntrError::LineIdEmpty => "line id slot is not allocated",
            IntrError::StaleLineId => "stale line id (generation mismatch)",
            IntrError::IllegalTransition => "requested transition is illegal from current state",
            IntrError::NestingOverflow => "interrupt nesting depth is at the bound",
            IntrError::DeferredFull => "deferred work ring has no free slot",
        };
        f.write_str(message)
    }
}

impl core::error::Error for IntrError {}
