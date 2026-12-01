// CEP:FILE: source/kernel/civ-sync/src/error.rs
// CEP:WHAT: Error enum for the synchronization models covering every failure mode of the crate's public API.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every ticket-lock, mutex, wait-queue, condition-variable, and semaphore failure nameable at call sites and in proofs (the civ-pmm/civ-proc error pattern).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 45 bytes (InvalidArgument); no allocation.
// CEP:EVIDENCE: unit test test_sync_error_display in source/kernel/civ-sync/tests/sync_tests.rs.
// CEP:SECURITY: Error variants leak no synchronization state beyond the classification itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the synchronization models.

use core::fmt;

/// Every failure the synchronization models can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:ID: CS-a71
// CEP:WHAT: The closed error taxonomy of the synchronization models: ten variants covering structural rejection, ticket-bound, holder, owner, recursion, waiter-duplication, capacity, sequence, and semaphore-count failures.
// CEP:WHY: Every primitive's failure behavior must be nameable and bounded (standards Law 6, design.md 3.5); one total enum lets call sites and proofs classify every rejection without inspecting state.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes of this crate's modeled scope.
// CEP:COST: O(1) construction; Copy type with no drop glue; Display is O(longest message 45 bytes); no allocation.
// CEP:EVIDENCE: unit test test_sync_error_display in tests/sync_tests.rs.
// CEP:SECURITY: Variants leak no synchronization internals beyond the failing classification (design.md CIV-REQ-009); a caller cannot distinguish lock states from error values alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SyncError {
    /// Argument structurally invalid: semaphore initial count outside [0, SEM_MAX], or a wake buffer smaller than the requested wake count.
    InvalidArgument,
    /// Ticket lock at the ticket-counter ceiling: next_ticket is u32::MAX, so issuing another ticket would wrap and reuse a value.
    TicketOverflow,
    /// Release or unlock attempted with no holder: the ticket lock has now_serving == next_ticket, or the mutex is Unlocked.
    NotHeld,
    /// Mutex lock attempted while another owner holds the mutex; in the real kernel this is the would-block signal the caller's blocking policy consumes.
    MutexHeld,
    /// Mutex unlock attempted by an owner that does not hold the mutex.
    NotOwner,
    /// Recursive acquisition would exceed RECURSION_LIMIT.
    RecursionLimit,
    /// Wait-queue push of a thread id already queued in the same queue.
    DuplicateWaiter,
    /// Wait queue has no free slot.
    QueueFull,
    /// Condition-variable sequence counter at u64::MAX; one more signal would wrap.
    SequenceOverflow,
    /// Semaphore release with count already at SEM_MAX and no waiter to hand the permit to.
    SemaphoreMax,
}

impl fmt::Display for SyncError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable synchronization failures without heap formatting (standards 25.3.1 analog); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 45 bytes (InvalidArgument); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_sync_error_display in source/kernel/civ-sync/tests/sync_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            SyncError::InvalidArgument => "invalid argument to synchronization primitive",
            SyncError::TicketOverflow => "ticket counter at u32 ceiling",
            SyncError::NotHeld => "primitive is not held",
            SyncError::MutexHeld => "mutex is held by another owner",
            SyncError::NotOwner => "caller is not the mutex owner",
            SyncError::RecursionLimit => "recursion limit exceeded",
            SyncError::DuplicateWaiter => "thread id already queued",
            SyncError::QueueFull => "wait queue has no free slot",
            SyncError::SequenceOverflow => "signal sequence at u64 ceiling",
            SyncError::SemaphoreMax => "semaphore count at maximum",
        };
        f.write_str(message)
    }
}

impl core::error::Error for SyncError {}
