// CEP:FILE: source/kernel/civ-sync/src/barrier.rs
// CEP:WHAT: The barrier model (design.md 3.5 barriers, ticket CEP-98): N-party rendezvous over caller-provided arrival backing with a monotonic generation counter, exactly one leader return per release, FIFO release of every parked waiter, and fail-closed generation ceiling, duplicate-arrival, and capacity paths.
// CEP:WHY: design.md 3.5 requires every synchronization primitive to declare its linearization point and memory-ordering semantics; a barrier's whole value is the rendezvous invariant (no participant passes until all N arrive) plus reusable generations (stale release epochs never validate), and those are state-machine properties this model pins before the kernel port pays for real cross-CPU interleaving (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new returns InvalidArgument for a zero-party barrier; wait returns DuplicateWaiter for a thread id already arrived in the current generation, QueueFull when the arrival backing is exhausted, InvalidArgument when the leader's release buffer cannot hold every parked waiter, and GenerationOverflow at the u64 ceiling; every error leaves arrivals and generation unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's generation realization is LOCK XADD on the generation word with Ordering::AcqRel (the Release half publishes the release epoch, the Acquire half orders each released waiter's post-barrier reads), executed under the barrier's internal critical section with the arrival-queue drain as plain stores (ticket CEP-96; decided, recorded here; the instruction sequence itself is the port). The arrival backing is caller-owned and exclusively borrowed; thread ids are opaque u64 values; the model is single-owner and deterministic (real park/unpark of the released waiters is the scheduler-side blocking integration, see blocking.rs, with the port-side realization ticket CEP-96); the caller's backing must hold at least parties-1 slots for a barrier to ever release, a sizing decision recorded here rather than checked (an undersized backing surfaces as the reachable QueueFull refusal).
// CEP:COST: wait O(arrivals) for the duplicate scan plus O(arrivals) for the leader's drain; accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/barrier_tests.rs; Kani proof proof_barrier_generation_conservation; registry entry CS-b62.
// CEP:SECURITY: Thread ids are untrusted opaque values (threat model TM-2): a duplicate arrival cannot double-count toward the party threshold, an out-of-bounds release buffer cannot silently truncate the wake set, and the generation never wraps, so a stale epoch from an earlier rendezvous can never alias a current one.

//! Barrier: N-party rendezvous with generation counting.

use crate::error::SyncError;
use crate::wait_queue::WaitQueue;

/// The result of one barrier wait: the release epoch and the leader flag.
///
/// `epoch` is the generation the wait participates in: the generation
/// currently being filled for non-leaders, and the generation just released
/// for the leader (the same value for all parties of one rendezvous).
/// `leader` is true for exactly one wait per release: the arrival that
/// found `parties - 1` threads already parked.
// CEP:WHAT: The barrier wait record: the release epoch both parties classes sync on and the exactly-one-per-release leader flag.
// CEP:WHY: design.md 3.5 barriers; the wait result must let a caller (and the Kani conservation harness) distinguish the leader doing the release work from the parked parties, and the shared epoch is the witness that all N parties observed the same rendezvous.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths of its own.
// CEP:ASSUMES: Constructed only by Barrier::wait; enforced by the private fields.
// CEP:COST: O(1) per accessor; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync barrier suite; Kani proof proof_barrier_generation_conservation.
// CEP:SECURITY: The record leaks only what wait already returned; the leader flag is the release authority for caller-side wake work.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BarrierWait {
    epoch: u64,
    leader: bool,
}

impl BarrierWait {
    /// The release epoch: the generation this wait is released in.
    // CEP:WHAT: Returns the generation this wait participates in (the leader returns the generation it just released).
    // CEP:WHY: The epoch is the barrier's synchronization witness: every party of one rendezvous returns the identical value, and a changed value across waits proves the barrier advanced (the reuse-across-generations contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Constructed only by Barrier::wait.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness.
    #[inline]
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// True when this wait was the release's leader (exactly one per
    /// generation).
    // CEP:WHAT: Returns the leader flag: true only for the arrival that completed the party count and executed the release.
    // CEP:WHY: The exactly-one-leader property is the barrier's work distribution contract (the leader drains the queue and advances the generation); making the flag observable lets matrices and harnesses pin the count per release.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Constructed only by Barrier::wait.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness; Kani proof proof_barrier_generation_conservation.
    #[inline]
    pub const fn is_leader(self) -> bool {
        self.leader
    }
}

/// The barrier: an N-party rendezvous with a monotonic generation counter.
///
/// # State and transitions
///
/// `parties` is the rendezvous size N (fixed at construction, N >= 1),
/// `arrivals` is the FIFO of thread ids parked in the current generation,
/// and `generation` counts completed releases. Invariants (proved by
/// harness CS-b62 over bounded symbolic wait sequences):
///
/// 1. `arrivals.len() <= parties - 1` at all times: the arrival that finds
///    `parties - 1` threads parked is the leader and never parks.
/// 2. Exactly one leader per release: the leader path is entered only when
///    `arrivals.len() == parties - 1`, it drains the queue, so the next
///    leader requires `parties` fresh waits.
/// 3. Wait conservation: `successful_waits == generation * parties +
///    arrivals.len()` after every operation; every successful wait either
///    completed a generation (consuming exactly `parties` waits) or is
///    parked in the current one.
/// 4. `generation` never wraps: the leader fails closed with
///    `SyncError::GenerationOverflow` at `u64::MAX`.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * non-leader `wait`: the linearization point is the arrival's entry into
///   the FIFO (the tail write plus count increment). Intended x86-64
///   mapping: plain stores inside the barrier's internal critical section.
///   Modeled memory-ordering contract: the parked waiter's state is
///   published before any observer running under the release's Acquire
///   edge reads it.
/// * leader `wait` (the release): the linearization point is the paired
///   increment of `generation` and the drain of the arrival queue, one
///   transition: the epoch change and the wake set are indivisible, which
///   is exactly what makes a release observable as a unit (no party can see
///   the new epoch while another still sees itself parked). Intended x86-64
///   mapping: `LOCK XADD` on the generation word under the internal
///   critical section, then plain stores draining the queue. Modeled
///   contract: AcqRel on the generation advance (Release publishes the
///   epoch, Acquire orders the leader's post-release reads after every
///   pre-release write it observed).
///
/// # Model boundary
///
/// This type models rendezvous accounting deterministically. Real
/// cross-CPU arrival interleaving, the park/unpark of released waiters
/// (see [`crate::blocking::BlockSet`] for the scheduler-side model), and
/// the interrupt-context legality of the internal critical section are the
/// kernel port's scope (ticket CEP-96).
// CEP:WHAT: The barrier state machine: FIFO arrival queue plus monotonic generation with the exactly-one-leader release, fail-closed ceiling, and reusable generations.
// CEP:WHY: design.md 3.5 barriers via CIV-REQ-004; the rendezvous (no one passes until all N arrive) and the no-wrap generation (stale epochs never validate) are the two properties a barrier exists for, and both are state-machine properties provable before the port.
// CEP:STATUS: complete
// CEP:FAILURE: InvalidArgument at construction for zero parties and on the leader path for an undersized release buffer; DuplicateWaiter for a re-arriving id; QueueFull on arrival-backing exhaustion; GenerationOverflow at the u64 ceiling; all failures leave arrivals and generation unchanged; no panic.
// CEP:ASSUMES: Opaque u64 thread ids; caller-owned arrival backing of at least parties-1 slots for a releasable barrier; single-owner deterministic model (realization is port scope, ticket CEP-96).
// CEP:COST: wait O(arrivals) duplicate scan plus O(arrivals) leader drain; accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/barrier_tests.rs; Kani proof proof_barrier_generation_conservation (CS-b62).
// CEP:SECURITY: TM-2: untrusted ids cannot double-count toward the threshold and cannot truncate the wake set; the generation cannot wrap so stale release epochs never alias current ones.
#[derive(Debug)]
pub struct Barrier<'a> {
    parties: usize,
    arrivals: WaitQueue<'a>,
    generation: u64,
}

impl<'a> Barrier<'a> {
    /// Constructs the barrier for `parties` threads over the caller's
    /// arrival backing.
    ///
    /// `parties` must be at least one: a zero-party barrier can never
    /// release (there is no arrival that could be the last one), so it is
    /// refused with `SyncError::InvalidArgument`. The backing must hold at
    /// least `parties - 1` slots for the barrier to ever release; an
    /// undersized backing is a legal but degenerate barrier whose waits
    /// fail closed with `SyncError::QueueFull` before the leader count is
    /// reached.
    // CEP:WHAT: Constructs the N-party barrier over caller-provided arrival backing, refusing the structurally unreleasable zero-party form.
    // CEP:WHY: design.md 3.5 barrier creation; the party count is the caller's rendezvous contract and the backing is the caller's capacity decision (Law 1 no hidden cost), while the zero-party refusal keeps the model total over meaningful rendezvous only.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for parties == 0; no state exists on error.
    // CEP:ASSUMES: The caller owns the backing exclusively for the barrier's lifetime; a backing shorter than parties-1 yields a degenerate never-releasing barrier (documented, refused per-wait).
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness, test_barrier_transactionality_and_ceiling.
    // CEP:SECURITY: The party count is trusted configuration, but the arrival ids and the release buffer are untrusted and checked per operation.
    pub fn new(parties: usize, backing: &'a mut [u64]) -> Result<Self, SyncError> {
        if parties == 0 {
            return Err(SyncError::InvalidArgument);
        }
        Ok(Self {
            parties,
            arrivals: WaitQueue::new(backing),
            generation: 0,
        })
    }

    /// Arrives at the barrier: parks the caller behind `parties - 1`
    /// earlier arrivals, or executes the release as the leader.
    ///
    /// Non-leader (`Ok` with `is_leader() == false`): the id joins the
    /// FIFO arrival queue; the returned `epoch` is the generation being
    /// filled, and the caller's blocking policy parks until it observes
    /// `generation() > epoch` (the model does not block; the release is
    /// observable through the generation accessor).
    ///
    /// Leader (`Ok` with `is_leader() == true`): this arrival found
    /// `parties - 1` threads parked; `released` receives their ids in FIFO
    /// arrival order (the exact wake set for the scheduler side), the
    /// generation advances by exactly one, and the returned `epoch` is the
    /// generation just released. `released.len()` must be at least the
    /// parked count or the operation fails closed with
    /// `SyncError::InvalidArgument` and arrives nothing.
    ///
    /// Re-arrival by an id already parked in the current generation is
    /// refused with `SyncError::DuplicateWaiter` (one wait per thread per
    /// generation, the same discipline the wait queue enforces); backing
    /// exhaustion is `SyncError::QueueFull`; both leave the barrier
    /// unchanged.
    // CEP:ID: CS-a148
    // CEP:WHAT: Applies the barrier arrival transition: parks behind parties-1 earlier arrivals or, as the exactly-one leader, drains the wake set into the caller's buffer and advances the generation by exactly one, with transactional typed refusals.
    // CEP:WHY: design.md 3.5 barriers with the mandated linearization-point declaration; the paired drain-and-advance is the indivisible release that makes the rendezvous observable as a unit, and handing the wake set to the leader is the scheduler-side blocking integration's exact input (blocking.rs).
    // CEP:STATUS: complete
    // CEP:FAILURE: DuplicateWaiter for a re-arriving id, QueueFull on backing exhaustion, InvalidArgument for an undersized leader release buffer, and GenerationOverflow at the u64 ceiling, all with arrivals and generation unchanged; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: Opaque u64 thread ids; the leader runs with the barrier's internal critical section held in the port (LOCK XADD realization, ticket CEP-96); the released buffer is untrusted and bounds-checked before any mutation.
    // CEP:COST: O(arrivals) duplicate scan; O(arrivals) drain on the leader path.
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness, test_barrier_transactionality_and_ceiling, test_barrier_reuse_across_generations; Kani proof proof_barrier_generation_conservation.
    // CEP:SECURITY: TM-2: the release wake set is exactly the FIFO of parked ids, never truncated, reordered, or fabricated; a re-arriving id cannot inflate the party count.
    pub fn wait(&mut self, tid: u64, released: &mut [u64]) -> Result<BarrierWait, SyncError> {
        if self.arrivals.contains(tid) {
            return Err(SyncError::DuplicateWaiter);
        }
        if self.arrivals.len() == self.parties - 1 {
            return self.release(released);
        }
        self.arrivals.push(tid)?;
        Ok(BarrierWait {
            epoch: self.generation,
            leader: false,
        })
    }

    /// The completed release count: the generation a new arrival syncs on.
    // CEP:WHAT: Returns the current generation (completed release count).
    // CEP:WHY: The generation is the release epoch authority; non-leader waiters poll it to observe their release (generation() > my epoch), and the accessor is the conservation witness the Kani harness tracks.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The generation only advances on the leader path (enforced by wait's single mutation site).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_reuse_across_generations; Kani proof proof_barrier_generation_conservation.
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The number of parties required for one release.
    // CEP:WHAT: Returns the fixed party count N.
    // CEP:WHY: The rendezvous size is the caller's contract; single-sourced from construction so sizing bugs localize.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Fixed for the barrier's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness.
    #[inline]
    pub const fn parties(&self) -> usize {
        self.parties
    }

    /// The number of threads parked in the current generation (always at
    /// most `parties - 1`).
    // CEP:WHAT: Returns the current generation's parked-arrival count.
    // CEP:WHY: The threshold witness: the leader is exactly the arrival that would make this count reach parties; pinning the bound parties-1 is invariant 1.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Invariant 1 (len <= parties-1) holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync barrier suite; Kani proof proof_barrier_generation_conservation.
    #[inline]
    pub const fn waiting(&self) -> usize {
        self.arrivals.len()
    }

    // CEP:WHAT: Executes the leader release: bounds-checks the wake buffer, drains the FIFO arrivals into it, and advances the generation by exactly one, as one indivisible transition.
    // CEP:WHY: The release is the barrier's linearization point (the paired drain-and-advance); checking the buffer bound before any mutation keeps the whole leader path transactional, which the conservation harness and the byte-identity matrix pin.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for an undersized released buffer and GenerationOverflow at the u64 ceiling, both before any mutation; no panic.
    // CEP:ASSUMES: Called only from wait with arrivals.len() == parties-1 and the arriving id not already parked (enforced by wait's guards); wake_n's undersized-buffer arm cannot fire after the pre-check (retained defense, unreachable from the leader path's input domain, standards 23.7).
    // CEP:COST: O(arrivals) drain plus O(1) advance.
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_rendezvous_and_leader_uniqueness, test_barrier_transactionality_and_ceiling; Kani proof proof_barrier_generation_conservation.
    fn release(&mut self, released: &mut [u64]) -> Result<BarrierWait, SyncError> {
        let parked = self.arrivals.len();
        if released.len() < parked {
            return Err(SyncError::InvalidArgument);
        }
        if self.generation == u64::MAX {
            return Err(SyncError::GenerationOverflow);
        }
        let epoch_released = self.generation;
        self.arrivals.wake_n(parked, released)?;
        self.generation += 1;
        Ok(BarrierWait {
            epoch: epoch_released,
            leader: true,
        })
    }
}

#[cfg(test)]
mod tests {
    //! Unit test for the generation ceiling, reachable only through the
    //! private state witness (the same witness pattern the condition
    //! variable's cfg(test) module uses), because 2^64-1 releases are
    //! outside any test budget. Not compiled into any non-test build.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::Barrier;
    use crate::error::SyncError;

    /// Parties used by the ceiling scenario.
    const CEILING_PARTIES: usize = 2;
    /// Arrival backing slots for the ceiling scenario.
    const CEILING_BACKING: usize = 1;

    #[test]
    // CEP:WHAT: Places the barrier at the u64 generation ceiling through the private state witness with one arrival parked, then asserts the leader wait fails closed with GenerationOverflow while the arrivals and generation stay unchanged.
    // CEP:WHY: Every documented error code needs a hitting test (standards 61.1); GenerationOverflow is reachable in bounded time only through the state witness, so this unit test pins the refusal the barrier matrices reference.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
    // CEP:ASSUMES: Host test target; the ceiling is set directly because 2^64-1 releases are outside any test budget (the condvar ceiling witness pattern).
    // CEP:COST: offline test execution; O(1) per operation.
    // CEP:EVIDENCE: cargo test -p civ-sync test_barrier_generation_overflow_ceiling.
    fn test_barrier_generation_overflow_ceiling() {
        let mut backing = [0u64; CEILING_BACKING];
        let mut barrier = Barrier::new(CEILING_PARTIES, &mut backing).expect("parties");
        let mut released = [0u64; CEILING_BACKING];
        let parked = barrier.wait(0x11, &mut released).expect("park");
        assert!(!parked.is_leader());
        barrier.generation = u64::MAX;
        let mut drain = [0u64; CEILING_BACKING];
        assert_eq!(
            barrier.wait(0x22, &mut drain).unwrap_err(),
            SyncError::GenerationOverflow,
            "the leader wait at the ceiling fails closed"
        );
        assert_eq!(
            (barrier.generation(), barrier.waiting()),
            (u64::MAX, CEILING_BACKING),
            "the ceiling refusal leaves the generation and arrivals unchanged"
        );
    }
}
