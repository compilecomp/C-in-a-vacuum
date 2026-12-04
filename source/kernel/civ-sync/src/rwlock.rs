// CEP:FILE: source/kernel/civ-sync/src/rwlock.rs
// CEP:WHAT: The read-write lock model (design.md 3.5 locking policy, ticket CEP-98): reader-count vs writer-mode state machine with a writer-preferring acquisition policy over caller-provided writer backing, direct handoff to the FIFO-front queued writer on both unlock paths, try variants, and explicit unlock-mismatch classes.
// CEP:WHY: design.md 3.5.5 admits read-write locks "where measured read concurrency justifies their complexity" and demands the same declared linearization point and memory-ordering semantics as every primitive; the two failure families unique to rwlocks (mode contention and unlock-mode mismatch) plus the writer-pending starvation policy are state-machine properties this model pins before the kernel port pays for real atomic instructions (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: read_lock returns RwLockHeld (write-held), WriterPending (prefer-writer armed), or ReaderLimit (u32 count ceiling); write_lock returns RwLockHeld (incompatible mode held, including the caller's own write: recursive write acquisition is refused as self-deadlock) or the queue refusals DuplicateWaiter/QueueFull; write_unlock returns NotHeld, ModeMismatch (read-held), or NotOwner; read_unlock returns NotHeld or ModeMismatch (write-held); every error leaves the mode and writer queue unchanged; no panic on any input (the model is poison-free by construction: there is no panic path whose detection would need poisoning).
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's mode realization is LOCK CMPXCHG on the packed mode word with Ordering::AcqRel on the acquire compare-exchange and Ordering::Release on both unlock stores (ticket CEP-96; decided, recorded here; the instruction sequence itself is the port). Readers are anonymous (the reader count is the read-mode authority; per-reader identity tracking is a port-side debugging decision, not a correctness requirement); writer ids are opaque u64 values; the writer backing is caller-owned and exclusively borrowed and must hold every simultaneously-queued writer; the model is single-owner and deterministic (real park/unpark of queued writers is the scheduler-side blocking integration, see blocking.rs, with the port-side realization ticket CEP-96); the policy is writer-preferring (new readers are refused while any writer is queued), chosen and recorded here rather than inherited: it bounds writer starvation at the price of read-acquire retries, and the alternative FIFO-by-arrival policy would need reader identity (the anonymous-reader decision above), so the two decisions are one recorded package.
// CEP:COST: read_lock, read_unlock, try_read, try_write O(1); write_lock O(queued writers) for the duplicate scan; write_unlock O(1) handoff; accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/rwlock_tests.rs; Kani proof proof_rwlock_mode_classification; registry entry CS-b61.
// CEP:SECURITY: The mode word and the writer queue are the sole authorities (threat model TM-2): a non-owner write_unlock never releases another owner's section (NotOwner, state unchanged), a reader cannot unlock a writer's section (ModeMismatch, state unchanged), and an untrusted writer id cannot double-queue (DuplicateWaiter).

//! Read-write lock: reader count vs writer mode with a writer-preferring
//! policy.

use crate::error::SyncError;
use crate::wait_queue::WaitQueue;

/// The read-write lock mode: unlocked, read-held by a bounded anonymous
/// reader count, or write-held by one opaque owner (design.md 3.5).
// CEP:WHAT: The three-mode read-write lock state vocabulary: Unlocked, ReadHeld{readers}, and WriteHeld{owner}.
// CEP:WHY: A closed mode set makes every rwlock position nameable and every illegal position (write unlock with readers present, read unlock under a writer) a typed failure classable without inspecting unrelated state (the MutexState pattern).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Transitions are enforced exclusively by RwLock; enforced by private mutation inside the lock.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync rwlock suite; Kani proof proof_rwlock_mode_classification.
// CEP:SECURITY: The owner field is the write-mode authority; it is only written through the checked acquisition paths.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub enum RwLockMode {
    /// No holder; both read and write acquisition succeed from here.
    #[default]
    Unlocked,
    /// Held read-mode by `readers` anonymous readers in `[1, u32::MAX]`.
    ReadHeld {
        /// The anonymous reader count.
        readers: u32,
    },
    /// Held write-mode by one opaque owner; readers and other writers are
    /// refused or queued.
    WriteHeld {
        /// The opaque thread identifier of the writing owner.
        owner: u64,
    },
}

/// The read-write lock state machine with a FIFO writer queue over
/// caller-provided backing.
///
/// # State, policy, and transitions
///
/// The lock is either `Unlocked`, `ReadHeld { readers }`, or
/// `WriteHeld { owner }`; `pending_writers` is the FIFO of writers that
/// found the lock held. The policy is **writer-preferring** (recorded in
/// the file CEP:ASSUMES): once any writer queues, new readers are refused
/// with `SyncError::WriterPending` until every queued writer has been
/// served, bounding writer starvation by read traffic at the price of
/// read-acquire retries.
///
/// Invariants (proved by harness CS-b61 over bounded symbolic operation
/// sequences):
///
/// 1. Queued writers imply a held mode: `pending_writers` is nonempty only
///    while the mode is `ReadHeld` or `WriteHeld` (writers queue only from
///    held states, and every unlock path either hands off to the queued
///    front or releases only when the queue is empty).
/// 2. `ReadHeld` implies `readers >= 1`, and the count never wraps
///    (`ReaderLimit` fails closed at `u32::MAX`).
/// 3. Handoff is direct: the FIFO-front queued writer becomes the owner
///    inside the unlock transition (no permit floats unowned; the same
///    no-lost-wakeup discipline the semaphore's direct handoff pins).
/// 4. Every refusal is transactional: mode and queue are unchanged.
///
/// `read_lock()`:
///
/// * `WriteHeld` -> refused `SyncError::RwLockHeld` (read cannot share a
///   writer's section; the caller's blocking policy parks and retries).
/// * queued writers -> refused `SyncError::WriterPending` (the policy arm).
/// * `ReadHeld` below the ceiling -> count increments.
/// * `Unlocked` (queue empty, per invariant 1) -> `ReadHeld { 1 }`.
///
/// `write_lock(writer)`:
///
/// * `Unlocked` -> `WriteHeld { writer }` (`Ok(true)`).
/// * `WriteHeld { writer }` by the same id -> refused
///   `SyncError::RwLockHeld`: recursive write acquisition is
///   self-deadlock, refused, never queued.
/// * any other held mode -> the writer joins the FIFO tail (`Ok(false)`:
///   the caller's blocking policy parks it; a later unlock hands the lock
///   directly to it, so a woken writer already owns the lock and never
///   re-queues). Queue refusals are `SyncError::DuplicateWaiter` /
///   `SyncError::QueueFull`.
///
/// `try_read` / `try_write` apply the same transitions as their blocking
/// counterparts but encode contention as `Ok(false)` without queueing and
/// without arming the policy (`Ok(false)` never enqueues, so a poller
/// cannot inflate the writer queue or starve itself behind its own
/// pending entry).
///
/// `write_unlock(owner)`:
///
/// * `WriteHeld { owner }` -> handoff: the FIFO-front queued writer
///   becomes the new owner (`Ok(Some(w))`, the unpark input for the
///   scheduler side) or the mode releases to `Unlocked` (`Ok(None)`).
/// * `WriteHeld { other }` -> refused `SyncError::NotOwner`, state
///   unchanged.
/// * `ReadHeld` -> refused `SyncError::ModeMismatch` (write unlock with
///   readers present; the unlock-mismatch class).
/// * `Unlocked` -> refused `SyncError::NotHeld`.
///
/// `read_unlock()`:
///
/// * `ReadHeld { n > 1 }` -> count decrements (`Ok(None)`).
/// * `ReadHeld { 1 }` -> the last reader hands off to the FIFO-front
///   queued writer (`Ok(Some(w))`, the write-mode promotion) or releases
///   to `Unlocked` (`Ok(None)`).
/// * `WriteHeld` -> refused `SyncError::ModeMismatch` (reader unlock on a
///   write-held lock; the unlock-mismatch class, the ticket's named
///   example).
/// * `Unlocked` -> refused `SyncError::NotHeld`.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `read_lock`/`try_read` success: the reader-count increment. Intended
///   x86-64 mapping: `LOCK CMPXCHG` on the packed mode word (compare the
///   current mode word, store the incremented count; a retry loop is the
///   port's scope, ticket CEP-96). Modeled memory-ordering contract:
///   Acquire on the successful transition (the reader's subsequent reads
///   observe every write made before the paired release).
/// * `write_lock` acquisition: the mode-word swap to `WriteHeld`.
///   Mapping: `LOCK CMPXCHG` comparing the Unlocked encoding; contract:
///   Acquire.
/// * `write_lock` queueing: the writer's entry into the FIFO (plain
///   stores under the port's internal critical section).
/// * `read_unlock`/`write_unlock`: the paired count decrement (or mode
///   release / handoff swap) — one transition; the handoff to the
///   dequeued writer is indivisible from the release, which is what keeps
///   the lock from floating unowned (invariant 3). Mapping: `LOCK CMPXCHG`
///   on the mode word; contract: Release (the unlocker's critical-section
///   writes happen-before the successor's acquisition).
///
/// # Model boundary
///
/// This type models the mode state machine and the writer queue
/// deterministically. Real atomic mode-word instructions, reader
/// identity tracking, priority inheritance, and the park/unpark of queued
/// writers (see [`crate::blocking::BlockSet`]) are the kernel port's
/// scope (ticket CEP-96).
// CEP:WHAT: The read-write lock state machine: anonymous reader count vs single writer mode with a FIFO writer queue, writer-preferring read refusal, direct handoff on both unlock paths, and the unlock-mismatch error classes.
// CEP:WHY: design.md 3.5.5 read-write locks with the mandated linearization-point declaration; the rwlock-specific defects (reader unlocking a writer's section, write unlock with readers present, writer starvation under continuous read traffic, recursive write self-deadlock) are exactly the typed, transactional failures this machine pins, and the writer-preferring policy is the declared, bounded-starvation answer to the read-traffic question design.md 3.5.5 poses.
// CEP:STATUS: complete
// CEP:FAILURE: RwLockHeld, WriterPending, ReaderLimit on the read path; RwLockHeld, DuplicateWaiter, QueueFull on the write path; NotHeld, ModeMismatch, NotOwner on the unlock paths; all with mode and queue unchanged; no panic (all arithmetic is guarded).
// CEP:ASSUMES: Anonymous readers with the count as the read-mode authority; opaque u64 writer ids; writer-preferring policy (file CEP:ASSUMES records the package decision with the FIFO alternative); caller-owned writer backing sized for the maximum simultaneously-queued writers; single-owner deterministic model (realization is port scope, ticket CEP-96).
// CEP:COST: read/unlock paths O(1); write_lock O(queued) duplicate scan; all allocation-free.
// CEP:EVIDENCE: unit tests in tests/rwlock_tests.rs; Kani proof proof_rwlock_mode_classification (CS-b61).
// CEP:SECURITY: TM-2: non-owner and mode-mismatched unlocks never mutate the state, so a hostile caller cannot free another thread's read or write section; the poison-free model needs no recovery protocol because no failure corrupts state.
#[derive(Debug)]
pub struct RwLock<'a> {
    mode: RwLockMode,
    pending_writers: WaitQueue<'a>,
}

impl<'a> RwLock<'a> {
    /// Constructs the unlocked read-write lock with the caller's writer
    /// backing.
    // CEP:WHAT: Constructs the unlocked read-write lock over caller-provided writer backing.
    // CEP:WHY: Caller-provided backing keeps the crate allocation-free and the queued-writer capacity an explicit caller decision (Law 1); a zero-length backing is a legal degenerate lock whose contended write_lock fails QueueFull, never a silent drop.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (a zero-length backing refuses write queueing, it does not fail construction).
    // CEP:ASSUMES: The caller owns the backing exclusively for the lock's lifetime; the backing must hold every simultaneously-queued writer.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_reader_writer_exclusion.
    // CEP:SECURITY: Backing contents are untrusted and only the live ring is ever read.
    #[inline]
    pub fn new(writer_backing: &'a mut [u64]) -> Self {
        Self {
            mode: RwLockMode::Unlocked,
            pending_writers: WaitQueue::new(writer_backing),
        }
    }

    /// Applies the read acquisition transition (blocking form).
    ///
    /// Succeeds from `Unlocked` or `ReadHeld` (incrementing the anonymous
    /// reader count, refusing at the `u32::MAX` ceiling). Refused with
    /// `SyncError::RwLockHeld` under `WriteHeld` and with
    /// `SyncError::WriterPending` while any writer is queued (the
    /// writer-preferring policy): both are would-block signals for the
    /// caller's blocking policy, and both leave the state unchanged.
    // CEP:ID: CS-a163
    // CEP:WHAT: Applies the read acquisition: increments the anonymous reader count from Unlocked or ReadHeld, refusing at the ceiling and classifying write-held contention (RwLockHeld) separately from queued-writer contention (WriterPending).
    // CEP:WHY: design.md 3.5 read-write lock read acquisition with the mandated linearization-point declaration; splitting the two contention classes lets the caller's blocking policy distinguish "park for mode change" from "retry behind the queued writer", and the guarded increment keeps the count from wrapping into a forged hold.
    // CEP:STATUS: complete
    // CEP:FAILURE: RwLockHeld under WriteHeld, WriterPending while writers are queued, ReaderLimit at the u32 ceiling; state unchanged on all three; no panic.
    // CEP:ASSUMES: Anonymous readers (the count is the authority); the LOCK CMPXCHG realization is the port scope (ticket CEP-96); the WriterPending arm fires from ReadHeld with a queued writer (the policy's starve-bound arm — the first test run of the exclusion matrix caught this check missing from the ReadHeld branch and it was root-caused into the branch, never into a weakened test) and from the Unlocked-with-queue state that invariant 1 makes unreachable (retained defense, standards 23.7).
    // CEP:COST: O(1); at most two comparisons and one field write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_reader_writer_exclusion, test_rwlock_writer_preference_and_handoff; Kani proof proof_rwlock_mode_classification.
    // CEP:SECURITY: TM-2: a refused read never mutates the writer's section or the queue; the count cannot wrap.
    pub fn read_lock(&mut self) -> Result<(), SyncError> {
        match self.mode {
            RwLockMode::WriteHeld { .. } => Err(SyncError::RwLockHeld),
            RwLockMode::ReadHeld { readers } => {
                if !self.pending_writers.is_empty() {
                    return Err(SyncError::WriterPending);
                }
                if readers == u32::MAX {
                    return Err(SyncError::ReaderLimit);
                }
                self.mode = RwLockMode::ReadHeld {
                    readers: readers + 1,
                };
                Ok(())
            }
            RwLockMode::Unlocked => {
                if !self.pending_writers.is_empty() {
                    return Err(SyncError::WriterPending);
                }
                self.mode = RwLockMode::ReadHeld { readers: 1 };
                Ok(())
            }
        }
    }

    /// Applies the read acquisition transition with the non-blocking
    /// result encoding (never queues, never arms the policy).
    ///
    /// `Ok(true)`: read mode acquired. `Ok(false)`: contended
    /// (`RwLockHeld` or `WriterPending` class), state unchanged.
    /// `Err(ReaderLimit)`: at the count ceiling, state unchanged.
    // CEP:WHAT: Applies the read acquisition with the non-blocking encoding: Ok(true) acquired, Ok(false) contended without queueing, Err at the count ceiling.
    // CEP:WHY: design.md 3.5 read-write locks need a try-variant for callers that cannot block; sharing the transition with read_lock keeps the state machine single-sourced so the two entry points cannot drift (standards 23.6.1), and never queueing keeps a poller from arming the writer-preference policy against itself.
    // CEP:STATUS: complete
    // CEP:FAILURE: Ok(false) with unchanged state on contention; Err(ReaderLimit) with unchanged state at the ceiling; no panic.
    // CEP:ASSUMES: Same state machine as read_lock; only the contention encoding differs.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_try_variants_and_no_queue_side_effect.
    // CEP:SECURITY: Identical fail-closed behavior to read_lock; no additional authority.
    pub fn try_read(&mut self) -> Result<bool, SyncError> {
        match self.read_lock() {
            Ok(()) => Ok(true),
            Err(SyncError::RwLockHeld) | Err(SyncError::WriterPending) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Applies the write acquisition transition (blocking form).
    ///
    /// `Ok(true)`: acquired (from `Unlocked`, the linearization point).
    /// `Ok(false)`: the lock is held in an incompatible mode and the
    /// writer is now queued at the FIFO tail — the caller's blocking
    /// policy parks it, and a later unlock hands the lock directly to it,
    /// so a woken writer already owns the lock and never re-queues.
    /// Recursive acquisition by the current owner is refused with
    /// `SyncError::RwLockHeld` (self-deadlock, never queued). Queue
    /// refusals (`DuplicateWaiter`, `QueueFull`) are transactional.
    // CEP:ID: CS-a164
    // CEP:WHAT: Applies the write acquisition: takes the lock from Unlocked, queues the writer FIFO behind any held mode with Ok(false), and refuses same-owner recursion as self-deadlock, all transactional.
    // CEP:WHY: design.md 3.5 read-write lock write acquisition with the mandated linearization-point declaration; the direct-handoff protocol (queue now, own on wake) removes the re-queue retry window exactly as the semaphore's handoff removes the lost-permit window, and refusing self-recursion turns the classic recursive-writer deadlock into a typed failure instead of a hang.
    // CEP:STATUS: complete
    // CEP:FAILURE: RwLockHeld for same-owner recursion; DuplicateWaiter for an already-queued writer and QueueFull on backing exhaustion, both with mode and queue unchanged; no panic.
    // CEP:ASSUMES: Opaque u64 writer ids; blocking on Ok(false) is the caller's policy with the wake-equals-ownership protocol (model boundary); the LOCK CMPXCHG realization is the port scope (ticket CEP-96).
    // CEP:COST: O(queued writers) duplicate scan on the queueing path; O(1) on the acquisition path.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff, test_rwlock_transactionality_and_unlock_mismatch; Kani proof proof_rwlock_mode_classification.
    // CEP:SECURITY: TM-2: a refused or queued write never mutates the holder's mode word; an untrusted writer id cannot double-queue.
    pub fn write_lock(&mut self, writer: u64) -> Result<bool, SyncError> {
        match self.mode {
            RwLockMode::Unlocked => {
                self.mode = RwLockMode::WriteHeld { owner: writer };
                Ok(true)
            }
            RwLockMode::WriteHeld { owner } => {
                if owner == writer {
                    return Err(SyncError::RwLockHeld);
                }
                self.pending_writers.push(writer)?;
                Ok(false)
            }
            RwLockMode::ReadHeld { .. } => {
                self.pending_writers.push(writer)?;
                Ok(false)
            }
        }
    }

    /// Applies the write acquisition transition with the non-blocking
    /// result encoding (never queues).
    ///
    /// `Ok(true)`: acquired from `Unlocked`. `Ok(false)`: the lock is
    /// held by another owner (write or read mode), state unchanged,
    /// nothing queued. `Err(RwLockHeld)`: the caller already holds the
    /// write mode (self-deadlock, refused even in try form so polling
    /// cannot mask it).
    // CEP:WHAT: Applies the write acquisition with the non-blocking encoding: Ok(true) from Unlocked, Ok(false) on foreign contention without queueing, Err on self-recursion.
    // CEP:WHY: design.md 3.5 read-write locks need a try-variant; sharing the transition with write_lock keeps the state machine single-sourced, and keeping the self-deadlock refusal in the try form prevents a poller from discovering the deadlock only at hang time.
    // CEP:STATUS: complete
    // CEP:FAILURE: Ok(false) with unchanged state on foreign contention; Err(RwLockHeld) with unchanged state on self-recursion; no panic.
    // CEP:ASSUMES: Same state machine as write_lock; only the contention encoding and the queueing side effect differ.
    // CEP:COST: O(1); no queue scan.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_try_variants_and_no_queue_side_effect.
    // CEP:SECURITY: Identical fail-closed behavior to write_lock; no additional authority.
    pub fn try_write(&mut self, writer: u64) -> Result<bool, SyncError> {
        match self.mode {
            RwLockMode::Unlocked => {
                self.mode = RwLockMode::WriteHeld { owner: writer };
                Ok(true)
            }
            RwLockMode::WriteHeld { owner } if owner == writer => Err(SyncError::RwLockHeld),
            RwLockMode::WriteHeld { .. } | RwLockMode::ReadHeld { .. } => Ok(false),
        }
    }

    /// Applies the write release transition for `owner`.
    ///
    /// Handoff: when a writer is queued, the FIFO-front writer becomes
    /// the new owner inside this transition (`Ok(Some(w))` — the unpark
    /// input for the scheduler side); otherwise the mode releases to
    /// `Unlocked` (`Ok(None)`). Refused with `SyncError::NotOwner` by any
    /// id other than the recorded owner, with `SyncError::ModeMismatch`
    /// while readers hold the lock (write unlock with readers present),
    /// and with `SyncError::NotHeld` when unlocked; state unchanged on
    /// every refusal.
    // CEP:ID: CS-a165
    // CEP:WHAT: Applies the write release: direct handoff to the FIFO-front queued writer or release to Unlocked, refusing non-owners (NotOwner), read-held mode (ModeMismatch), and unlocked (NotHeld) transactionally.
    // CEP:WHY: design.md 3.5 read-write lock write release with the mandated linearization-point declaration; the owner check is the write-mode authority (a hostile caller must not free another owner's section, TM-2), the ModeMismatch class is half of the ticket's unlock-mismatch taxonomy, and the direct handoff keeps the lock from ever floating unowned.
    // CEP:STATUS: complete
    // CEP:FAILURE: NotOwner for a foreign id, ModeMismatch while read-held, NotHeld when unlocked; state unchanged on all three; no panic.
    // CEP:ASSUMES: The LOCK CMPXCHG realization and the Release handoff edge are the port scope (ticket CEP-96).
    // CEP:COST: O(1); one queue pop or one mode write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff, test_rwlock_transactionality_and_unlock_mismatch; Kani proof proof_rwlock_mode_classification.
    // CEP:SECURITY: TM-2: write_unlock by any id other than the recorded owner is refused with the state byte-for-byte unchanged; the woken successor is exactly the FIFO-front writer, never skipped or fabricated.
    pub fn write_unlock(&mut self, owner: u64) -> Result<Option<u64>, SyncError> {
        match self.mode {
            RwLockMode::Unlocked => Err(SyncError::NotHeld),
            RwLockMode::ReadHeld { .. } => Err(SyncError::ModeMismatch),
            RwLockMode::WriteHeld { owner: held } => {
                if held != owner {
                    return Err(SyncError::NotOwner);
                }
                Ok(self.promote_or_release())
            }
        }
    }

    /// Applies the read release transition (any reader; readers are
    /// anonymous).
    ///
    /// Above one reader the count decrements (`Ok(None)`). The last
    /// reader hands off to the FIFO-front queued writer (`Ok(Some(w))`,
    /// the write-mode promotion that arms the prefer-writer policy's
    /// payoff) or releases to `Unlocked` (`Ok(None)`). Refused with
    /// `SyncError::ModeMismatch` while a writer holds the lock (reader
    /// unlock on write-held — the ticket's named unlock-mismatch example)
    /// and with `SyncError::NotHeld` when unlocked; state unchanged on
    /// both.
    // CEP:ID: CS-a166
    // CEP:WHAT: Applies the read release: decrements the count, or as the last reader hands off to the FIFO-front queued writer or releases, refusing write-held mode (ModeMismatch) and unlocked (NotHeld) transactionally.
    // CEP:WHY: design.md 3.5 read-write lock read release with the mandated linearization-point declaration; the read-side unlock-mismatch class is the other half of the ticket's taxonomy (a reader unlocking a writer's section must be a typed failure, not a count corruption), and the last-reader handoff is where the queued writer's wait ends (invariant 3, no floating owner).
    // CEP:STATUS: complete
    // CEP:FAILURE: ModeMismatch while write-held and NotHeld when unlocked, both with state unchanged; no panic (the guarded decrement cannot underflow).
    // CEP:ASSUMES: Anonymous readers: any read-side caller may release one count, the model's authority being the count itself; the LOCK CMPXCHG realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1); at most one comparison, one queue pop.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff, test_rwlock_transactionality_and_unlock_mismatch; Kani proof proof_rwlock_mode_classification.
    // CEP:SECURITY: TM-2: the mismatch refusal never decrements the writer's mode word; the promotion target is exactly the FIFO-front writer.
    pub fn read_unlock(&mut self) -> Result<Option<u64>, SyncError> {
        match self.mode {
            RwLockMode::Unlocked => Err(SyncError::NotHeld),
            RwLockMode::WriteHeld { .. } => Err(SyncError::ModeMismatch),
            RwLockMode::ReadHeld { readers } => {
                if readers > 1 {
                    self.mode = RwLockMode::ReadHeld {
                        readers: readers - 1,
                    };
                    return Ok(None);
                }
                Ok(self.promote_or_release())
            }
        }
    }

    /// The complete mode (for lock debugging, tests, and proofs).
    // CEP:WHAT: Returns the complete read-write lock mode as an RwLockMode value.
    // CEP:WHY: Tests, proofs, and lock debugging compare exact modes; one Copy accessor keeps the witness total while mutation stays on the checked paths.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one Copy.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_transactionality_and_unlock_mismatch.
    #[inline]
    pub const fn mode(&self) -> RwLockMode {
        self.mode
    }

    /// The current reader count: zero unless the mode is `ReadHeld`.
    // CEP:WHAT: Returns the anonymous reader count (zero outside read mode).
    // CEP:WHY: The count is the read-mode authority; observation without mutation, derived from the mode so the two can never disagree.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 2 (ReadHeld implies readers >= 1) holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_reader_writer_exclusion; Kani proof proof_rwlock_mode_classification.
    #[inline]
    pub const fn readers(&self) -> u32 {
        match self.mode {
            RwLockMode::ReadHeld { readers } => readers,
            RwLockMode::Unlocked | RwLockMode::WriteHeld { .. } => 0,
        }
    }

    /// The write-mode owner id, or `None` when not write-held.
    // CEP:WHAT: Returns the write-mode owner id if any.
    // CEP:WHY: Ownership observation without state mutation, single-sourced from the mode; the blocking integration reads it to build the Mutex-contention-style park record.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff.
    #[inline]
    pub const fn writer(&self) -> Option<u64> {
        match self.mode {
            RwLockMode::WriteHeld { owner } => Some(owner),
            RwLockMode::Unlocked | RwLockMode::ReadHeld { .. } => None,
        }
    }

    /// The number of writers queued behind the current holder (nonzero
    /// only while the mode is held — invariant 1).
    // CEP:WHAT: Returns the queued-writer count.
    // CEP:WHY: The policy witness: a nonzero value is what arms the WriterPending refusal for new readers, and pinning the queued-implies-held invariant is harness CS-b61's property 1.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 1 (queued implies held) holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff; Kani proof proof_rwlock_mode_classification.
    #[inline]
    pub const fn writers_pending(&self) -> usize {
        self.pending_writers.len()
    }

    // CEP:WHAT: Applies the shared final-release transition: pop the FIFO-front queued writer and install it as the new owner (the direct handoff), or release the mode to Unlocked when no writer is queued.
    // CEP:WHY: write_unlock and the last-reader read_unlock share the identical handoff semantics (invariant 3: the lock never floats unowned between holders); one private core keeps the two unlock paths single-sourced so they cannot drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: none on this path; the callers have already validated the held mode and ownership, so the mode word write is the only effect.
    // CEP:ASSUMES: Called only from the two unlock paths with a valid held mode (enforced by the callers' match guards).
    // CEP:COST: O(1); one queue pop and one mode write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_writer_preference_and_handoff; Kani proof proof_rwlock_mode_classification.
    fn promote_or_release(&mut self) -> Option<u64> {
        match self.pending_writers.pop_front() {
            Some(writer) => {
                self.mode = RwLockMode::WriteHeld { owner: writer };
                Some(writer)
            }
            None => {
                self.mode = RwLockMode::Unlocked;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Unit test for the reader-count ceiling, reachable only through the
    //! private state witness (the same witness pattern the condition
    //! variable's cfg(test) module uses), because 2^32-1 read
    //! acquisitions are outside any test budget. Not compiled into any
    //! non-test build.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{RwLock, RwLockMode};
    use crate::error::SyncError;

    /// Writer backing slots for the ceiling scenario.
    const CEILING_WRITERS: usize = 1;

    #[test]
    // CEP:WHAT: Places the lock at the u32 reader-count ceiling through the private state witness, then asserts read_lock fails closed with ReaderLimit and the mode and writer queue stay unchanged.
    // CEP:WHY: Every documented error code needs a hitting test (standards 61.1); ReaderLimit is reachable in bounded time only through the state witness, so this unit test pins the refusal the rwlock matrices reference.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
    // CEP:ASSUMES: Host test target; the ceiling is set directly because 2^32-1 acquisitions are outside any test budget.
    // CEP:COST: offline test execution; O(1) per operation.
    // CEP:EVIDENCE: cargo test -p civ-sync test_rwlock_reader_limit_ceiling.
    fn test_rwlock_reader_limit_ceiling() {
        let mut backing = [0u64; CEILING_WRITERS];
        let mut lock = RwLock::new(&mut backing);
        lock.mode = RwLockMode::ReadHeld { readers: u32::MAX };
        assert_eq!(
            lock.read_lock().unwrap_err(),
            SyncError::ReaderLimit,
            "the reader count at the ceiling fails closed"
        );
        assert_eq!(
            (lock.mode(), lock.writers_pending()),
            (RwLockMode::ReadHeld { readers: u32::MAX }, 0),
            "the ceiling refusal leaves the mode and queue unchanged"
        );
        assert_eq!(
            lock.read_unlock().unwrap(),
            None,
            "the ceiling itself still unlocks one reader count"
        );
        assert_eq!(
            lock.readers(),
            u32::MAX - 1,
            "one count below the ceiling reads again"
        );
        assert!(lock.read_lock().is_ok());
        assert_eq!(lock.readers(), u32::MAX, "the count returns to the ceiling");
    }
}
