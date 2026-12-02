// CEP:FILE: source/kernel/civ-block/src/error.rs
// CEP:WHAT: Error enum for the block I/O layer model covering every failure mode of its public API: construction validation, request geometry rejections, ring capacity, untrusted completion identifiers and status words, flush ordering refusals, and the deadline boundary.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; design.md 6.1 (error recovery) and 5.3 (device input is untrusted) make every rejection a named, typed value the caller can branch on, never a panic or a silent drop.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 46 bytes (DuplicateCompletion); no allocation.
// CEP:EVIDENCE: display assertions and every-arm coverage in source/kernel/civ-block/tests/block_tests.rs; the fail-closed arms are pinned by the Kani harnesses in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Variants leak no queue internals beyond the classification of the rejection itself (design.md CIV-REQ-009); messages are fixed strings; threat model TM-1 (malicious device input) and TM-2 (malicious caller) are the modeled attackers behind the completion and argument rejections.

//! Failure modes of the block I/O layer model.

use core::fmt;

/// Every failure the block I/O layer model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). Rejections are transactional: the
/// queue state is byte-identical after every error return (pinned by the
/// Kani harnesses and the test matrix).
// CEP:WHAT: The closed error taxonomy of the block layer model.
// CEP:WHY: One total error enum makes every submission, pop, completion, timeout, and drain failure nameable at call sites and in proofs, satisfying the bounded-failure law and design.md 6.1 error recovery.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 46 bytes); no allocation.
// CEP:EVIDENCE: display assertions in tests/block_tests.rs.
// CEP:SECURITY: Variants leak no queue internals beyond the rejection class (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BlockError {
    /// A constructor argument is structurally invalid (zero block size).
    InvalidArgument,
    /// A backing store is empty, or the completion backing cannot hold one record per request slot.
    RingTooSmall,
    /// A read or write request carries a zero block count.
    InvalidCount,
    /// A flush request carries a nonzero block count or a nonzero buffer identifier.
    InvalidFlush,
    /// The logical block address plus the block count overflows the u64 domain.
    AddressOverflow,
    /// The block count times the device block size overflows the u64 domain.
    ByteOverflow,
    /// The submission ring already holds its capacity of pending requests.
    QueueFull,
    /// The submission ring holds no pending request to pop.
    SubmissionEmpty,
    /// The request slot array holds no free slot for a popped request.
    OutstandingFull,
    /// The device status word is not one of the decodable device statuses.
    InvalidStatus,
    /// The completion identifier does not address this queue (malformed bits or out-of-range index).
    UnknownCompletion,
    /// The completion identifier addresses a retired or never-minted request (free slot or generation mismatch).
    StaleCompletion,
    /// The request was already completed and its record awaits draining.
    DuplicateCompletion,
    /// The flush ordering barrier refuses this completion.
    BarrierViolation,
    /// The request deadline is not before the supplied clock reading.
    DeadlineNotReached,
    /// The completion ring holds no record to drain.
    CompletionEmpty,
}

impl fmt::Display for BlockError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable block-layer failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 46 bytes (DuplicateCompletion); no allocation, no locks.
    // CEP:EVIDENCE: display assertions across the test matrix in tests/block_tests.rs.
    // CEP:SECURITY: Messages are fixed strings; no queue internals are disclosed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            BlockError::InvalidArgument => "invalid argument for the block model",
            BlockError::RingTooSmall => "backing store is empty or undersized for the slot count",
            BlockError::InvalidCount => "read or write request has a zero block count",
            BlockError::InvalidFlush => "flush request carries a block count or buffer",
            BlockError::AddressOverflow => "logical block address plus count overflows",
            BlockError::ByteOverflow => "block count times block size overflows",
            BlockError::QueueFull => "submission ring has no free entry",
            BlockError::SubmissionEmpty => "submission ring has no pending request",
            BlockError::OutstandingFull => "request slot array has no free slot",
            BlockError::InvalidStatus => "device completion status word is not decodable",
            BlockError::UnknownCompletion => "completion identifier does not address this queue",
            BlockError::StaleCompletion => "completion identifier is not a live request",
            BlockError::DuplicateCompletion => "request already completed and awaits draining",
            BlockError::BarrierViolation => "flush ordering barrier refuses this completion",
            BlockError::DeadlineNotReached => "request deadline is not before the clock",
            BlockError::CompletionEmpty => "completion ring has no record",
        };
        f.write_str(message)
    }
}

impl core::error::Error for BlockError {}
