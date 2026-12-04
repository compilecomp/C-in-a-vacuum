// CEP:FILE: source/kernel/civ-sync/src/error.rs
// CEP:WHAT: Error enum for the synchronization models covering every failure mode of the crate's public API across the design.md 3.5 ticket-lock, mutex, wait-queue, condition-variable, semaphore, read-write-lock, barrier, futex-like, per-CPU, lock-dependency, RCU/epoch, and blocking-integration surfaces.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every synchronization failure nameable at call sites and in proofs (the civ-pmm/civ-proc error pattern), and the CEP-98 surfaces extend the same closed set instead of growing per-module error types (design.md 0.3 completeness rule: the set is closed, a new failure mode is a new variant plus a registry update).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 45 bytes (InvalidArgument); no allocation.
// CEP:EVIDENCE: unit test test_sync_error_display in source/kernel/civ-sync/tests/sync_tests.rs plus the exact-message pins in the CEP-98 matrices (tests/rwlock_tests.rs, tests/lockdep_tests.rs, tests/rcu_tests.rs).
// CEP:SECURITY: Error variants leak no synchronization state beyond the classification itself (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the synchronization models.

use core::fmt;

/// Every failure the synchronization models can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule).
// CEP:ID: CS-a71
// CEP:WHAT: The closed error taxonomy of the synchronization models: twenty variants covering structural rejection, ticket-bound, holder, owner, recursion, waiter-duplication, capacity, sequence, and semaphore-count failures (the design.md 3.5 core) plus the CEP-98 surface failures (rwlock mode contention, writer-pending, reader ceiling, unlock mode mismatch, barrier generation ceiling, per-CPU id bounds, lockdep cycles, held-stack capacity, RCU epoch ceiling, and deferred-free capacity).
// CEP:WHY: Every primitive's failure behavior must be nameable and bounded (standards Law 6, design.md 3.5); one total enum lets call sites and proofs classify every rejection without inspecting state, and one shared set keeps the scheduler-side blocking integration able to classify refusals from every primitive through one match.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes of this crate's modeled scope.
// CEP:COST: O(1) construction; Copy type with no drop glue; Display is O(longest message 45 bytes); no allocation.
// CEP:EVIDENCE: unit test test_sync_error_display in tests/sync_tests.rs; exact-message pins in the CEP-98 matrices.
// CEP:SECURITY: Variants leak no synchronization internals beyond the failing classification (design.md CIV-REQ-009); a caller cannot distinguish lock states from error values alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SyncError {
    /// Argument structurally invalid: semaphore initial count outside [0, SEM_MAX], or a wake buffer smaller than the requested wake count.
    InvalidArgument,
    /// Ticket lock at the ticket-counter ceiling: next_ticket is u64::MAX, so issuing another ticket would wrap and reuse a value.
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
    /// Read-write lock acquisition refused because the lock is held in an incompatible mode (read under write-held, write under any hold including the caller's own write: recursive write acquisition is refused as self-deadlock); the would-block signal for the caller's blocking policy.
    RwLockHeld,
    /// Read-write lock read acquisition refused because at least one writer is already queued (the prefer-writer policy armed); new readers must not starve the queued writer.
    WriterPending,
    /// Read-write lock reader count at the u32::MAX ceiling; one more reader would wrap the count.
    ReaderLimit,
    /// Unlock mode mismatch: a read-side unlock on a write-held lock, or a write-side unlock on a read-held lock (ticket CEP-98's unlock-mismatch class; the lock is held, but not in the mode this unlock releases).
    ModeMismatch,
    /// Barrier generation counter at u64::MAX; one more release would wrap the generation and alias stale release epochs.
    GenerationOverflow,
    /// Per-CPU operation with a cpu id outside the caller-provided slot array's bounds; the id is untrusted (threat model TM-2) and fails closed without touching any slot.
    CpuIdOutOfRange,
    /// Lock-dependency acquisition refused because the would-be edges close a directed cycle in the lock-order graph (a deadlock-in-waiting, detected at record time instead of at hang time).
    CycleDetected,
    /// Lock-dependency held-class stack at capacity; the caller's backing cannot track one more nested acquisition.
    StackFull,
    /// RCU/epoch grace advance refused at the u64::MAX epoch ceiling; one more synchronize would wrap the epoch and break the epoch-ordering reclamation argument.
    EpochOverflow,
    /// RCU deferred-free queue at capacity; the caller's backing cannot accept one more deferred cookie (backpressure is a typed refusal, never a silent drop or unsafe early reclaim).
    DeferredFull,
}

impl fmt::Display for SyncError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable synchronization failures without heap formatting (standards 25.3.1 analog); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 45 bytes (InvalidArgument); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_sync_error_display in source/kernel/civ-sync/tests/sync_tests.rs plus the CEP-98 exact-message pins.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            SyncError::InvalidArgument => "invalid argument to synchronization primitive",
            SyncError::TicketOverflow => "ticket counter at u64 ceiling",
            SyncError::NotHeld => "primitive is not held",
            SyncError::MutexHeld => "mutex is held by another owner",
            SyncError::NotOwner => "caller is not the mutex owner",
            SyncError::RecursionLimit => "recursion limit exceeded",
            SyncError::DuplicateWaiter => "thread id already queued",
            SyncError::QueueFull => "wait queue has no free slot",
            SyncError::SequenceOverflow => "signal sequence at u64 ceiling",
            SyncError::SemaphoreMax => "semaphore count at maximum",
            SyncError::RwLockHeld => "rwlock held in an incompatible mode",
            SyncError::WriterPending => "a writer is queued ahead of readers",
            SyncError::ReaderLimit => "rwlock reader count at u32 ceiling",
            SyncError::ModeMismatch => "unlock mode does not match the held mode",
            SyncError::GenerationOverflow => "barrier generation at u64 ceiling",
            SyncError::CpuIdOutOfRange => "cpu id outside the per-cpu slot bounds",
            SyncError::CycleDetected => "lock order would create a cycle",
            SyncError::StackFull => "held-lock stack at capacity",
            SyncError::EpochOverflow => "rcu epoch at u64 ceiling",
            SyncError::DeferredFull => "rcu deferred-free queue is full",
        };
        f.write_str(message)
    }
}

impl core::error::Error for SyncError {}
