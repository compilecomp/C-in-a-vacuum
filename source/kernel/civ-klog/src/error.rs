// CEP:FILE: source/kernel/civ-klog/src/error.rs
// CEP:WHAT: Error enum for the kernel logging crate covering every failure mode of its public API: structural validation of backing stores, codec buffer shape and untrusted discriminants, reserved-field validation, sequence exhaustion, ring overflow under the fail-closed policy, rate-limiter table exhaustion and tick regression, and crash-store exhaustion.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every encode, decode, log, permit, and crash-record failure nameable at call sites and in proofs instead of a panic or a silent drop (design.md 3.1 kernel logging; 17.2 crash recorder).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 55 bytes (RingFull); no allocation.
// CEP:EVIDENCE: display assertions in test_codec_round_trip_fail_closed in source/kernel/civ-klog/tests/klog_tests.rs; Kani harnesses CS-b47 through CS-b51 in src/proofs/.
// CEP:SECURITY: Error variants leak no log contents, sequence values, or panic details; messages are fixed strings.

//! Failure modes of the kernel logging crate.

use core::fmt;

/// Every failure the kernel logging crate can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). Every variant is fail-closed: the
/// caller receives a typed value and the callee's state is unchanged
/// (the documented transactionality contract of each operation).
// CEP:ID: CS-a121
// CEP:WHAT: The closed error taxonomy of the kernel logging crate: ten named failure modes across codec, ring, rate limiter, and crash recorder.
// CEP:WHY: One total error enum makes every logging failure nameable at call sites and in proofs, satisfying the bounded-failure law (standards Law 6) for the design.md 3.1 logging path and the design.md 17.2 crash path.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 55 bytes); no allocation.
// CEP:EVIDENCE: display assertions in test_codec_round_trip_fail_closed; classification assertions across tests CS-c102 through CS-c111 in the crate's test binaries (tests/klog_tests.rs and tests/klog_ring_rate_tests.rs).
// CEP:SECURITY: Variants leak no log contents or panic details; messages are fixed strings.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum KlogError {
    /// The caller-provided backing store is structurally invalid (empty).
    InvalidArgument,
    /// The codec buffer length differs from RECORD_BYTES.
    InvalidBuffer,
    /// The encoded level byte is not a known LogLevel discriminant.
    InvalidLevel,
    /// The encoded facility byte is not a known LogFacility discriminant.
    InvalidFacility,
    /// A reserved codec byte is nonzero.
    ReservedNonZero,
    /// The monotonic sequence counter is at the u64 ceiling.
    SequenceOverflow,
    /// The ring is at capacity and the policy is FailClosed.
    RingFull,
    /// The rate-limiter key table has no free slot for a new key.
    RateTableFull,
    /// The window tick moved backwards for an already-tracked key.
    TickRegression,
    /// The crash store is at capacity.
    CrashStoreFull,
}

impl fmt::Display for KlogError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable logging failures without heap formatting (standards Law 1: formatting is hidden cost, banned on kernel logging paths); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 55 bytes (RingFull); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_codec_round_trip_fail_closed in source/kernel/civ-klog/tests/klog_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            KlogError::InvalidArgument => "invalid backing store for kernel log",
            KlogError::InvalidBuffer => "codec buffer length is not the record size",
            KlogError::InvalidLevel => "encoded level byte is not a known discriminant",
            KlogError::InvalidFacility => "encoded facility byte is not a known discriminant",
            KlogError::ReservedNonZero => "reserved codec byte is nonzero",
            KlogError::SequenceOverflow => "log sequence counter is at the u64 ceiling",
            KlogError::RingFull => "kernel log ring is at capacity under fail-closed policy",
            KlogError::RateTableFull => "rate limiter key table has no free slot",
            KlogError::TickRegression => "window tick moved backwards for a tracked key",
            KlogError::CrashStoreFull => "crash recorder store is at capacity",
        };
        f.write_str(message)
    }
}

impl core::error::Error for KlogError {}
