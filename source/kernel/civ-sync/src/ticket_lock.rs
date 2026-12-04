// CEP:FILE: source/kernel/civ-sync/src/ticket_lock.rs
// CEP:WHAT: The ticket spinlock model (design.md 3.5 spinlocks): monotonic u64 ticket allocation and service counters, fairness by construction, fail-closed ticket-ceiling and release-without-holder paths.
// CEP:WHY: design.md 3.5 requires spinlocks and mandates a declared linearization point and memory-ordering semantics per primitive; the two-counter ticket formulation makes FIFO fairness a property of the state machine itself, provable over symbolic operation sequences, before the kernel port pays for real atomic instructions (ticket CEP-96 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: acquire returns TicketOverflow when next_ticket is u64::MAX (the fail-closed ceiling; wrapping is unreachable); release returns NotHeld when now_serving == next_ticket; both leave state unchanged; no panic on any input.
// CEP:ASSUMES: The model is single-owner and deterministic: each public operation is one linearized state transition; interleaving, real atomics (LOCK XADD), and spin loops are the kernel port's scope (ticket CEP-96); the u64 counter width bounds the lock's lifetime to 2^64-1 total acquires (ticket CEP-97, closed at this increment: the owner's width decision is u64).
// CEP:COST: acquire and release O(1); every accessor O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/sync_tests.rs; Kani proof proof_ticket_mutual_exclusion_core; registry entry CS-b22.
// CEP:SECURITY: The holder is exactly the ticket equal to now_serving (threat model TM-2: a caller presenting any other ticket value is not the holder); release refuses without a holder; ticket values are never reused within the model, so a stale ticket cannot become the holder again.

//! Ticket spinlock state machine.

use crate::error::SyncError;

/// One issued ticket: the opaque token `TicketLock::acquire` returns.
///
/// A ticket is a position in the lock's FIFO service order. The holder of
/// the lock is exactly the ticket whose value equals `now_serving` while
/// `now_serving < next_ticket` (see `TicketLock::is_holder`).
///
/// # Why ABA is impossible within the model
///
/// An ABA event on service order requires `now_serving` to return to a
/// value it already served. `now_serving` only advances (by one, only from
/// a held state) and never exceeds `next_ticket`, and `next_ticket` never
/// wraps because `acquire` fails closed at `u64::MAX`. Every ticket value
/// is therefore issued at most once over the lock's lifetime and served at
/// most once; a ticket that has been served can never again equal
/// `now_serving`. The price of this bound is the lifetime ceiling of
/// ticket CEP-97: after 2^32-1 total acquires the lock refuses further
/// acquires forever.
// CEP:WHAT: The opaque ticket token type carrying one u64 service-order position.
// CEP:WHY: A newtype keeps tickets type-distinct from raw counters so a caller cannot accidentally pass a counter or a thread id where a ticket belongs; the private field prevents forging a ticket out of band.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Ticket semantics are enforced exclusively by TicketLock; enforced by the private field.
// CEP:COST: O(1) per access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync ticket suite; Kani proof proof_ticket_mutual_exclusion_core.
// CEP:SECURITY: The token names a queue position; it leaks no lock state beyond what acquire already returned.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ticket(u64);

impl Ticket {
    /// The ticket's numeric service-order value.
    // CEP:WHAT: Returns the ticket's numeric service-order value.
    // CEP:WHY: Fairness tests and lock-debugging tooling compare a ticket against the service counter; one accessor marks the boundary where the opaque token becomes a number.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order.
    #[inline]
    pub const fn value(self) -> u64 {
        self.0
    }

    // CEP:WHAT: Constructs a ticket from a raw service-order value for the per-CPU slot's allocation path (crate-internal).
    // CEP:WHY: The per-CPU lock (ticket CEP-98) applies the same ticket semantics per slot, so it issues the same opaque token type from its own counters; keeping the constructor crate-private preserves the public invariant that tickets originate only from a lock's checked allocation path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function over u64.
    // CEP:ASSUMES: Called only by the per-CPU acquire path with its slot's pre-increment allocation counter.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: Crate-private: a caller cannot forge a ticket out of band.
    #[inline]
    pub(crate) const fn from_raw(value: u64) -> Self {
        Self(value)
    }
}

/// The ticket spinlock state machine: `next_ticket` (allocation counter)
/// plus `now_serving` (service counter).
///
/// # State
///
/// `next_ticket` counts every acquire ever issued; `now_serving` counts
/// every release ever served. Invariants (proved by harness CS-b22 over
/// bounded symbolic operation sequences):
///
/// 1. `now_serving <= next_ticket` after every operation: `release`
///    refuses when `now_serving == next_ticket` (`SyncError::NotHeld`).
/// 2. The lock is held iff `now_serving < next_ticket`; the holder is
///    exactly the ticket with value `now_serving` (mutual exclusion core:
///    at most one ticket satisfies `is_holder` at any state, because
///    holding is equality against one monotonic counter).
/// 3. Both counters are non-decreasing and bounded by `u64::MAX`:
///    `acquire` fails closed with `SyncError::TicketOverflow` when
///    `next_ticket == u64::MAX`, so no counter ever wraps.
/// 4. Fairness: tickets are served in exact issue order, because
///    `now_serving` advances by one from the minimum outstanding ticket.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `acquire`: the linearization point is the increment of `next_ticket`
///   by one (the ticket allocation transition). Intended x86-64 mapping:
///   `LOCK XADD` (fetch-and-add) on the ticket counter, which returns the
///   pre-increment value as the ticket; the caller then observes
///   `now_serving` with acquire loads (plain x86-64 loads already have
///   acquire semantics; no fence is required on that architecture).
///   Modeled memory-ordering contract: the allocation transition is
///   atomic and totally ordered; in the port, `LOCK`-prefixed read-modify
///   writes are sequentially consistent on x86-64, which is at least the
///   Acquire/Release pairing this model requires (the exact Rust
///   `AtomicU32::fetch_add` ordering choice is recorded in ticket
///   CEP-96).
/// * `release`: the linearization point is the increment of `now_serving`
///   by one (the service transition). Intended x86-64 mapping: `LOCK XADD`
///   on the service counter (`LOCK INC` suffices where the released value
///   is not consumed; lock debugging consumes it, design.md 3.5). Modeled
///   contract: Release ordering; the releasing thread's critical-section
///   writes happen-before the successor's acquisition of the observed
///   `now_serving`, which is the handoff edge mutual exclusion depends on.
///
/// # Kernel-port ordering decisions (recorded; ticket CEP-96)
///
/// The Acquire/Release contracts the model declares map onto concrete x86-64
/// instruction and Rust-ordering choices, decided and recorded here so the
/// port has no undecided memory-ordering surface:
///
/// * ticket allocation: `AtomicU64::fetch_add(1, Ordering::AcqRel)` on
///   `next_ticket` (`LOCK XADD`; the Release half publishes the allocation,
///   the Acquire half orders the caller's subsequent critical-section reads);
/// * service observation in the spin loop: `now_serving.load(Ordering::Acquire)`
///   (plain x86-64 loads already have acquire semantics);
/// * release: `now_serving.store(previous + 1, Ordering::Release)`
///   (`LOCK INC`/`LOCK XADD`; the Release edge is the handoff that mutual
///   exclusion depends on).
///
/// # Model boundary
///
/// This type models the lock's state machine deterministically for
/// verification. Real atomic instructions (`LOCK XADD`), cache-coherency
/// behavior, spinning, and cross-CPU interleaving are the kernel port's
/// scope (ticket CEP-96). The modeled operations are total and panic-free;
/// every failure is a typed `SyncError` and leaves state unchanged.
// CEP:WHAT: The ticket spinlock state machine over next_ticket and now_serving with fail-closed ceiling and release guards.
// CEP:WHY: design.md 3.5 spinlocks with the mandated linearization-point declaration; the two-counter formulation makes FIFO fairness and ABA-freedom state-machine properties dischargeable by Kani before the port pays for atomics (ticket CEP-96 scope).
// CEP:STATUS: complete
// CEP:FAILURE: acquire returns TicketOverflow at the u64::MAX ceiling, release returns NotHeld when unheld; both leave state unchanged; no panic on any input.
// CEP:ASSUMES: Single-owner deterministic model (interleaving and real LOCK XADD instructions are the port scope, ticket CEP-96); the u64 width decision (ticket CEP-97, closed) bounds the lifetime to 2^64-1 acquires behind the same fail-closed ceiling.
// CEP:COST: acquire and release O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/sync_tests.rs; Kani proof proof_ticket_mutual_exclusion_core (CS-b22).
// CEP:SECURITY: The service counter is the sole holder authority (TM-2): any ticket not equal to now_serving is refused implicitly by never being the holder, and release without a holder fails closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct TicketLock {
    next_ticket: u64,
    now_serving: u64,
}

impl TicketLock {
    /// The freshly constructed, unlocked lock: both counters at zero.
    // CEP:WHAT: Constructs the unlocked ticket lock with both counters at zero.
    // CEP:WHY: One named fresh value makes the initialization contract mechanical; ticket 0 is the first ticket the lock will ever issue.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-sync ticket suite.
    #[inline]
    pub const fn new() -> Self {
        Self {
            next_ticket: 0,
            now_serving: 0,
        }
    }

    /// Rebuilds the lock from explicit counter values, for lock debugging
    /// and verification (design.md 3.5 lock debugging).
    ///
    /// The state is accepted iff it satisfies the crate invariants:
    /// `now_serving <= next_ticket`. Every other pair is refused with
    /// `SyncError::InvalidArgument`. This constructor is the state
    /// restoration path used by lock-debugging tooling and by the
    /// adversarial tests that must reach the `u64::MAX` ticket ceiling
    /// without performing 2^32-1 acquires; production code constructs the
    /// lock with `new`.
    // CEP:ID: CS-a74
    // CEP:WHAT: Validates and rebuilds a ticket lock from explicit next_ticket/now_serving counters, refusing every invariant-violating pair.
    // CEP:WHY: design.md 3.5 names lock debugging as a component; state restoration must not be able to forge a violating state (now_serving above next_ticket), so the constructor fails closed exactly like every other untrusted input path (TM-2) and simultaneously gives tests and proofs a total way to reach boundary states such as the u64::MAX ceiling.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument when now_serving > next_ticket; no state exists on error.
    // CEP:ASSUMES: Caller is kernel-internal lock-debugging or verification code; production paths use new.
    // CEP:COST: O(1); one comparison plus construction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_overflow_boundary, test_ticket_lock_release_without_hold.
    // CEP:SECURITY: Refusing now_serving > next_ticket keeps the state machine's reachable set identical to the operation-derived reachable set; no restored state can claim a holder that was never issued.
    pub const fn from_counters(next_ticket: u64, now_serving: u64) -> Result<Self, SyncError> {
        if now_serving > next_ticket {
            return Err(SyncError::InvalidArgument);
        }
        Ok(Self {
            next_ticket,
            now_serving,
        })
    }

    /// Allocates the next ticket, advancing `next_ticket` by one.
    ///
    /// Returns the issued ticket. The caller spins (in the port; blocking
    /// policy is the caller's) until that ticket's value equals
    /// `now_serving`; the holder is exactly that ticket.
    ///
    /// Fails closed with `SyncError::TicketOverflow` when `next_ticket` is
    /// `u64::MAX`: issuing one more ticket would wrap the counter and reuse
    /// a ticket value, breaking the no-reuse property that makes ABA
    /// impossible. State is unchanged on error.
    // CEP:ID: CS-a72
    // CEP:WHAT: Allocates and returns the next ticket, advancing next_ticket by one, refusing at the u64::MAX ticket ceiling.
    // CEP:WHY: design.md 3.5 spinlock acquisition; the fail-closed ceiling preserves ticket monotonicity, so fairness and ABA-freedom hold for the lock's entire bounded lifetime (ticket CEP-97 records the width bound honestly).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TicketOverflow when next_ticket == u64::MAX (state unchanged); no other failure path; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: Single-owner model; the LOCK XADD realization and its memory ordering are the port scope (ticket CEP-96).
    // CEP:COST: O(1); one comparison, one increment, one construction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order, test_ticket_lock_overflow_boundary; Kani proof proof_ticket_mutual_exclusion_core.
    // CEP:SECURITY: TM-2: any caller gets a ticket or a typed error; allocation is bounded and never reuses a value, so a stale ticket from a previous lifetime cannot alias a live one.
    pub fn acquire(&mut self) -> Result<Ticket, SyncError> {
        if self.next_ticket == u64::MAX {
            return Err(SyncError::TicketOverflow);
        }
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        Ok(Ticket(ticket))
    }

    /// Serves the holder's ticket, advancing `now_serving` by one.
    ///
    /// Legal exactly when the lock is held (`now_serving < next_ticket`);
    /// a release without a holder returns `SyncError::NotHeld` and leaves
    /// state unchanged. The guard makes the increment overflow-free:
    /// `now_serving` is strictly below `next_ticket <= u64::MAX` on the
    /// success path.
    // CEP:ID: CS-a73
    // CEP:WHAT: Advances now_serving by one exactly when the lock is held, refusing holder-less release with a typed error and unchanged state.
    // CEP:WHY: design.md 3.5 spinlock release; refusing release without a holder keeps now_serving <= next_ticket invariant (the mutual-exclusion core precondition), and the service-order advance is what makes handoff FIFO.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NotHeld when now_serving == next_ticket (state unchanged); no other failure path; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: Single-owner model; the release's LOCK XADD/LOCK INC realization and its Release-ordering handoff edge are the port scope (ticket CEP-96).
    // CEP:COST: O(1); one comparison, one increment.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_release_without_hold, test_ticket_lock_fairness_order; Kani proof proof_ticket_mutual_exclusion_core.
    // CEP:SECURITY: A holder-less release is the classic double-release corruption; refusing it keeps the service counter aligned with the allocation counter (TM-2 fail-closed discipline).
    pub fn release(&mut self) -> Result<(), SyncError> {
        if self.now_serving >= self.next_ticket {
            return Err(SyncError::NotHeld);
        }
        self.now_serving += 1;
        Ok(())
    }

    /// True when the lock is held: exactly one ticket (the one equal to
    /// `now_serving`) is in the critical section.
    // CEP:WHAT: Reports whether the lock is currently held.
    // CEP:WHY: Lock debugging and tests need the held/unheld classification; deriving it from the invariant (now_serving < next_ticket) keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over the reachable states.
    // CEP:ASSUMES: Invariant now_serving <= next_ticket holds (enforced by release and from_counters).
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.now_serving < self.next_ticket
    }

    /// True exactly when `ticket` is the current holder: the lock is held
    /// and the ticket's value equals `now_serving`.
    // CEP:WHAT: Decides whether a given ticket is the current holder.
    // CEP:WHY: "The holder is exactly ticket == now_serving" is the core ownership contract of the ticket lock (design.md 3.5); one predicate names it for tests, proofs, and lock debugging.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate: every ticket that is not the served value is refused (returns false).
    // CEP:ASSUMES: The ticket was issued by this lock instance; tickets from other locks are meaningless values that simply fail the equality.
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order; Kani proof proof_ticket_mutual_exclusion_core.
    // CEP:SECURITY: TM-2: a forged or stale ticket value fails the equality against the monotonic service counter and is never reported as the holder.
    #[inline]
    pub const fn is_holder(&self, ticket: Ticket) -> bool {
        self.now_serving < self.next_ticket && ticket.value() == self.now_serving
    }

    /// The number of issued-but-unreleased tickets (the queue depth).
    ///
    /// Overflow-free: the invariant `now_serving <= next_ticket` makes the
    /// subtraction exact.
    // CEP:WHAT: Returns the pending ticket count (issued minus served).
    // CEP:WHY: Queue-depth observation for lock debugging and fairness tests; the subtraction is exact under the crate invariant.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function under the invariant.
    // CEP:ASSUMES: now_serving <= next_ticket (enforced by release and from_counters).
    // CEP:COST: O(1); one subtraction.
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order.
    #[inline]
    pub const fn pending(&self) -> u64 {
        self.next_ticket - self.now_serving
    }

    /// The service counter: the ticket value currently holding the lock,
    /// or the next-to-hold ticket when unlocked.
    // CEP:WHAT: Returns the now_serving counter.
    // CEP:WHY: The service counter is the lock's holder authority; exposing it read-only keeps state private while letting callers implement the spin observation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_fairness_order.
    #[inline]
    pub const fn now_serving(&self) -> u64 {
        self.now_serving
    }

    /// The allocation counter: the value of the next ticket to be issued.
    // CEP:WHAT: Returns the next_ticket counter.
    // CEP:WHY: Fairness tests and overflow-boundary checks observe the allocation counter; read-only exposure keeps mutation on the checked acquire path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_ticket_lock_overflow_boundary.
    #[inline]
    pub const fn next_ticket(&self) -> u64 {
        self.next_ticket
    }
}

impl Default for TicketLock {
    // CEP:WHAT: Defaults to the freshly constructed unlocked lock.
    // CEP:WHY: The conventional Default for a no-argument constructor keeps clippy's new_without_default contract and gives generic code a fresh-lock value.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync ticket suite.
    fn default() -> Self {
        Self::new()
    }
}
