// CEP:FILE: source/kernel/civ-sched/src/run_queue.rs
// CEP:WHAT: The multilevel feedback run queue over a caller-provided u64 backing store: PRIORITY_LEVELS bounded FIFO rings with strict-priority dequeue, quantum demotion, global anti-starvation boost, O(1) load accounting with a watermark, and a work-stealing entry point.
// CEP:WHY: design.md 3.4 requires runnable queues, priority management, fair scheduling, preemption support, load balancing, and scheduler statistics; the multilevel feedback queue is the declared candidate whose starvation bound is closed-form over named constants (W = BOOST_INTERVAL + (CAPACITY_PER_LEVEL - 1) * QUANTUM, see the crate docs) and whose final selection must come from measured performance and formal analysis (design.md 3.4 mandate, ticket CEP-95).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-93
// CEP:FAILURE: Every fallible operation returns a typed error (SchedError) instead of panicking; failed operations leave the queue state unchanged; dequeue and steal_highest return None on an empty queue; no allocation, no I/O.
// CEP:ASSUMES: Thread identifiers are opaque u64 values owned by the caller (civ-thread, design.md 3.3, is a declared dependency that does not exist yet); the backing store length is exactly PRIORITY_LEVELS * CAPACITY_PER_LEVEL (validated at construction); the queue is single-owner (the owning CPU) and cross-CPU access needs the design.md 3.5 synchronization increment.
// CEP:COST: enqueue O(levels * capacity) for the uniqueness scan plus O(1) ring work; dequeue, steal, and demotion source discovery O(levels) to O(levels * capacity); boost O(population); all counters O(1); all allocation-free.
// CEP:EVIDENCE: adversarial tests in source/kernel/civ-sched/tests/sched_tests.rs; Kani harnesses in source/kernel/civ-sched/src/proofs.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: Every level index is bounds-checked before use, every ring index is reduced into the level's owned slot region so corrupted metadata cannot escape it, all counter arithmetic is saturating, and every untrusted input fails closed with a typed error (design.md CIV-REQ-004/005).

//! Multilevel feedback run queue.

use crate::error::SchedError;

/// Number of priority levels in the run queue.
///
/// Level 0 is the highest priority (fresh and interactive threads); level
/// `PRIORITY_LEVELS - 1` is the bottom (long-running CPU-bound threads).
// CEP:WHAT: The level count of the multilevel queue.
// CEP:WHY: design.md 3.4 priority management; one named constant instead of a scattered 16 literal (standards Law 7) keeps every bound, check, and formula over levels closed-form.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value 16 is the declared candidate baseline: enough feedback depth to separate interactive from CPU-bound work while the drain scan stays a 16-counter pass; revisable only by the measured selection (design.md 3.4, ticket CEP-95).
// CEP:COST: compile-time only; sizes the per-level metadata arrays.
// CEP:EVIDENCE: pinned by the level-bounds tests in tests/sched_tests.rs and the Kani harnesses in src/proofs.rs.
pub const PRIORITY_LEVELS: usize = 16;

/// Ring capacity of one priority level, in thread identifiers.
// CEP:WHAT: The per-level ring capacity.
// CEP:WHY: design.md 3.4 runnable queues are bounded in this model; a named capacity keeps the level-full classification, the boost overflow bound, and the starvation bound exact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value 64 is the declared candidate baseline for per-CPU runnable depth; the caller sizes one backing store of PRIORITY_LEVELS * CAPACITY_PER_LEVEL slots per CPU.
// CEP:COST: compile-time only; sizes the backing-store requirement.
// CEP:EVIDENCE: pinned by the capacity-exhaustion and boost-overflow tests in tests/sched_tests.rs.
pub const CAPACITY_PER_LEVEL: usize = 64;

/// Boost cadence B in ticks: the interval at which the caller invokes boost_all.
// CEP:WHAT: The anti-starvation boost cadence in ticks.
// CEP:WHY: design.md 3.4 fair scheduling; the starvation bound W = B + (K - 1) * Q in the crate docs is closed-form only if B is a named constant (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition; the queue itself keeps no tick counter (no time source by design), so the cadence is the caller's periodic policy.
// CEP:ASSUMES: The caller invokes boost_all every B ticks; the value 64 (sixteen quanta at QUANTUM = 4) is the declared candidate baseline, revisable only by the measured selection (ticket CEP-95).
// CEP:COST: compile-time only; no runtime cost until the caller acts on it.
// CEP:EVIDENCE: the bound formula and its premises in the crate docs; boost tests in tests/sched_tests.rs; Kani harness proof_boost_conserves_multiset (RUN RESOURCE-LIMITED in the recorded central run).
pub const BOOST_INTERVAL: u16 = 64;

/// A per-CPU multilevel feedback run queue over a caller-provided backing store.
///
/// The backing store is one flat u64 slice of exactly
/// `PRIORITY_LEVELS * CAPACITY_PER_LEVEL` slots; level `l` owns the region
/// `[l * CAPACITY_PER_LEVEL, (l + 1) * CAPACITY_PER_LEVEL)`. Each level is a
/// FIFO ring recorded by a head index and a length; the live entries of
/// level `l` occupy `(head + 0 .. head + len) mod CAPACITY_PER_LEVEL` within
/// the level's region. The queue owns no memory and performs no allocation.
// CEP:WHAT: The run queue data structure: flat caller-owned backing, per-level ring metadata, and O(1) accounting counters.
// CEP:WHY: design.md 3.4 runnable queues over bounded state; caller-provided backing (standards 25.5) keeps the crate allocation-free and makes one RunQueue the model of one per-CPU queue.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure itself fails only through the typed errors of its methods.
// CEP:ASSUMES: Single-owner discipline (one CPU); backing length validated once at construction; thread identifiers are opaque and may be any u64 including 0.
// CEP:COST: O(1) field access; the metadata is 2 * PRIORITY_LEVELS + 2 u16 counters plus the borrowed slice.
// CEP:EVIDENCE: adversarial tests in tests/sched_tests.rs; Kani harnesses in src/proofs.rs.
// CEP:SECURITY: Fields are crate-visible only for the proof harnesses and the state witness; no field is public, so ring metadata cannot be forged outside the crate.
#[derive(Debug)]
pub struct RunQueue<'a> {
    // Crate-visible for the Kani harnesses and the state witness.
    pub(crate) slots: &'a mut [u64],
    pub(crate) heads: [u16; PRIORITY_LEVELS],
    pub(crate) lens: [u16; PRIORITY_LEVELS],
    pub(crate) runnable: u16,
    pub(crate) watermark: u16,
}

impl<'a> RunQueue<'a> {
    // CEP:WHAT: Proof-only constructor over a compile-time-zeroed literal backing; identical validation to the public constructor, skipping only the runtime clear pass whose postcondition the literal already satisfies.
    // CEP:WHY: The fill loop (1024 iterations) exceeds every declared unwind budget, so bounded harnesses cannot pass through the public constructor; the literal zeroed array discharges the same no-stale-identifier postcondition at compile time, keeping the model honest (standards Law 3: the invariant is enforced, not assumed).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SchedError::InvalidArgument for any backing length other than the exact required geometry; no state exists on error.
    // CEP:ASSUMES: The caller passes a compile-time-zeroed literal (the harnesses do); a caller-provided unconstrained slice must use the public constructor instead.
    // CEP:COST: O(1) validation only; proof-time path, excluded from all non-Kani builds by cfg(kani).
    // CEP:EVIDENCE: cargo kani -p civ-sched harnesses proof_enqueue_dequeue_conservation et al.; registered results per verification/proof-registry.json (CS-b17 through CS-b20 RUN RESOURCE-LIMITED in the recorded central run, CS-b21 verified).
    // CEP:SECURITY: Private to the crate and compiled only under cfg(kani); unreachable from any kernel or user build.
    /// Proof-only construction over a compile-time-zeroed literal backing.
    ///
    /// Skips the O(capacity) clear pass of [`RunQueue::new`]: a literal
    /// `[0; PROOF_SLOTS]` array is zeroed at compile time, so the clear
    /// pass's postcondition (no stale identifier observable, ring metadata
    /// valid) holds without the runtime loop, and the bounded harnesses stay
    /// inside the declared unwind budget (the fill loop is 1024 iterations,
    /// far above the SOLVER-TOOLING loop bound). Validation is identical to
    /// the public constructor.
    #[cfg(kani)]
    pub(crate) fn from_zeroed(backing: &'a mut [u64]) -> Result<Self, SchedError> {
        let required = PRIORITY_LEVELS.saturating_mul(CAPACITY_PER_LEVEL);
        if backing.len() != required {
            return Err(SchedError::InvalidArgument);
        }
        Ok(Self {
            slots: backing,
            heads: [0; PRIORITY_LEVELS],
            lens: [0; PRIORITY_LEVELS],
            runnable: 0,
            watermark: 0,
        })
    }

    /// Validates the backing store, clears every slot, and builds the empty
    /// queue.
    // CEP:ID: CS-a61
    // CEP:WHAT: Constructs an empty run queue over a caller-provided u64 backing store of the exact required length.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the clear pass discharges the no-stale-identifier obligation for caller-supplied memory (byte-identical state comparisons and no disclosure of previous queue contents).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SchedError::InvalidArgument for any backing length other than PRIORITY_LEVELS * CAPACITY_PER_LEVEL (the zero-length and oversized cases included); no state exists on error.
    // CEP:ASSUMES: The caller owns the backing store exclusively for the queue's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1) validation plus one O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) clearing pass (1024 u64 stores at the shipped constants); allocation-free.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a queue over caller-supplied slots cannot guarantee a deterministic fresh state (ring metadata valid, stale identifiers never observable) without writing every slot once; the construction performs exactly that pass plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-sched test_fresh_queue_empty_and_backing_validated.
    // CEP:SECURITY: Backing contents are untrusted; after construction no slot can surface a thread identifier the caller did not enqueue.
    pub fn new(backing: &'a mut [u64]) -> Result<Self, SchedError> {
        let required = PRIORITY_LEVELS.saturating_mul(CAPACITY_PER_LEVEL);
        if backing.len() != required {
            return Err(SchedError::InvalidArgument);
        }
        backing.fill(0);
        Ok(Self {
            slots: backing,
            heads: [0; PRIORITY_LEVELS],
            lens: [0; PRIORITY_LEVELS],
            runnable: 0,
            watermark: 0,
        })
    }

    /// Appends a thread identifier to a level's ring tail.
    ///
    /// Precedence of checks: level range, queue-wide uniqueness, then level
    /// capacity; a rejected enqueue leaves the queue byte-identical.
    // CEP:ID: CS-a62
    // CEP:WHAT: Enqueues one opaque thread identifier at a level with range, uniqueness, and capacity validation.
    // CEP:WHY: design.md 3.4 runnable queues; the uniqueness invariant (a thread is queued at most once) is what makes dequeue, demotion, and stealing lossless, so it is enforced at the single entry point instead of assumed by the callers.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SchedError::LevelOutOfRange when level >= PRIORITY_LEVELS, SchedError::DuplicateThread when the identifier is already queued at any level, and SchedError::LevelFull when the target ring holds CAPACITY_PER_LEVEL threads; each rejection leaves the queue state unchanged.
    // CEP:ASSUMES: The level argument is untrusted (any u8); the identifier is untrusted (any u64, including a value a previous queue held: only this queue's live entries matter).
    // CEP:COST: O(1) range and capacity checks; O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) duplicate scan (1024 slot reads at the shipped constants) before the O(1) ring write; all allocation-free.
    // CEP:OPTIMAL: not-optimal
    // CEP:OPTPROOF: the uniqueness invariant over opaque u64 identifiers with no per-thread state requires inspecting every live ring slot of this queue, so the scan is the representation's lower bound; the implementation performs exactly that scan before the write and performs no work after a rejection.
    // CEP:OPTNOTE: an O(1) membership structure (intrusive per-thread queue links owned by the thread manager, or a generation map keyed by identifier) removes the scan entirely and is tracked as ticket CEP-93 pending the civ-thread integration (design.md 3.3); until then the cost is paid once per enqueue and is independent of the enqueue rate of other queues.
    // CEP:EVIDENCE: cargo test -p civ-sched test_level_bounds_rejected_transactionally, test_capacity_exhaustion_is_exact, test_duplicate_enqueue_refused; Kani harness proof_enqueue_dequeue_conservation (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: Untrusted level and identifier inputs fail closed with typed errors; the watermark update happens only after the write, so a rejected enqueue can never move the accounting.
    pub fn enqueue(&mut self, level: u8, tid: u64) -> Result<(), SchedError> {
        let level_index = usize::from(level);
        if level_index >= PRIORITY_LEVELS {
            return Err(SchedError::LevelOutOfRange);
        }
        if self.locate(tid).is_some() {
            return Err(SchedError::DuplicateThread);
        }
        if usize::from(self.lens[level_index]) >= CAPACITY_PER_LEVEL {
            return Err(SchedError::LevelFull);
        }
        self.ring_push(level_index, tid);
        self.runnable = self.runnable.saturating_add(1);
        if self.runnable > self.watermark {
            self.watermark = self.runnable;
        }
        Ok(())
    }

    /// Removes and returns the highest-priority thread, or None when the
    /// queue is empty (the idle-thread policy is the caller's).
    // CEP:ID: CS-a63
    // CEP:WHAT: Dequeues the head of the lowest-numbered non-empty level, FIFO within the level, None on empty.
    // CEP:WHY: design.md 3.4 strict priority with FIFO within level is the dispatch contract every CPU depends on; one selection path (pop_highest, shared with steal_highest) keeps the contract single-sourced and provable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total and returns None exactly when every level is empty; the empty case is the documented handoff point where the caller runs its idle thread (design.md 3.4 idle threads).
    // CEP:ASSUMES: The queue is the owning CPU's run queue; the caller honors strict priority (never idles while the queue is non-empty) for the starvation bound to hold.
    // CEP:COST: O(PRIORITY_LEVELS) occupancy scan (16 u16 loads at the shipped constants) plus O(1) ring pop; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_drain_is_strict_priority_order, test_fifo_within_level_exact; Kani harness proof_priority_dominance (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: The returned identifier is exactly the head entry of the highest non-empty level; no identifier outside the queue can be produced (pinned by the drain matrix; the registered mechanical check, Kani harness proof_enqueue_dequeue_conservation, is RUN RESOURCE-LIMITED in the recorded central run).
    pub fn dequeue(&mut self) -> Option<u64> {
        self.pop_highest()
    }

    /// Moves a queued thread to the next-lower level's tail, preserving the
    /// FIFO order of every thread left behind.
    ///
    /// A bottom-level thread stays at the bottom level and re-enters at its
    /// tail (round-robin at the bottom, matching `Decision::PreemptToNext`).
    // CEP:ID: CS-a65
    // CEP:WHAT: Demotes one thread by one level, to the destination tail, with membership and destination-capacity validation.
    // CEP:WHY: design.md 3.4 multilevel feedback: a thread that consumed its quantum sinks one level so interactive work stays ahead; the source ring's remaining threads keep their relative order, which the FIFO invariant requires.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SchedError::NotQueued when the identifier is not queued at any level, and SchedError::LevelFull when the destination level's ring is already at capacity; both rejections leave the queue byte-identical (the capacity check happens before any mutation).
    // CEP:ASSUMES: The destination of a bottom-level thread is the bottom level itself (len unchanged, so the capacity check is skipped by construction); the identifier is untrusted (any u64).
    // CEP:COST: O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) locate scan plus O(len) in-ring shift of the source level plus O(1) push; the total never exceeds one level region of moves; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_demotion_preserves_membership.
    // CEP:SECURITY: A missing identifier fails closed; the removal path cannot drop a second thread because the shift moves exactly the successors of the removed offset.
    pub fn demote(&mut self, tid: u64) -> Result<(), SchedError> {
        let (source, offset) = match self.locate(tid) {
            Some(found) => found,
            None => return Err(SchedError::NotQueued),
        };
        let destination = if source + 1 >= PRIORITY_LEVELS {
            source
        } else {
            source + 1
        };
        if destination != source && usize::from(self.lens[destination]) >= CAPACITY_PER_LEVEL {
            return Err(SchedError::LevelFull);
        }
        let moved = self.remove_at(source, offset);
        self.ring_push(destination, moved);
        Ok(())
    }

    /// Boosts the whole population across the top levels: every thread moves
    /// to the shallowest level with room, so the boost concatenation (level
    /// 0's FIFO order, then level 1's, and so on to the bottom) is
    /// re-chunked into CAPACITY_PER_LEVEL-sized chunks from level 0 down.
    ///
    /// Per-level FIFO order is preserved and level 0's own entries stay at
    /// their positions. The operation is total: the queue's own population
    /// invariant (runnable below the total capacity) guarantees the
    /// distributed layout always fits, so a population above the level-zero
    /// capacity no longer fails closed (ticket CEP-94's hierarchical
    /// distribution); the deeper levels simply receive the overflow chunks.
    // CEP:ID: CS-a66
    // CEP:WHAT: Boosts every queued thread to the shallowest level with room (the concatenation re-chunked into capacity-sized chunks from level 0 down), per-level FIFO preserved, total over every reachable queue state.
    // CEP:WHY: design.md 3.4 fair scheduling and anti-starvation: the periodic global boost is the mechanism behind the documented bound W = BOOST_INTERVAL + (population - 1) * QUANTUM (crate docs, unconditional under the hierarchical distribution); the previous fail-closed guard voided the bound for populations above the level-zero capacity (ticket CEP-94), and the distributed scheme closes that hole while keeping per-level FIFO and the multiset exactly; the mechanical premises (strict-priority drain and boost conservation) are registered to the Kani harnesses proof_priority_dominance and proof_boost_conserves_multiset (both RUN RESOURCE-LIMITED in the recorded central run; the properties are not established there).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over every reachable queue state (the population invariant bounds the layout inside the queue's total capacity). The BoostOverflow refusal class no longer exists (ticket CEP-94; removed from the error enum).
    // CEP:ASSUMES: The caller invokes this every BOOST_INTERVAL ticks; every level's FIFO order is preserved; level 0's own entries stay at their positions and the lower levels' entries append behind them; the destination cursor advances monotonically so each thread is written to its chunk exactly once.
    // CEP:COST: O(population) ring pops and pushes (at most one move per queued thread) plus O(PRIORITY_LEVELS) cursor advancement in the worst case; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_boost_preserves_multiset_and_order (the below-capacity, at-capacity, and above-capacity families); Kani harness proof_boost_conserves_multiset (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: The cursor discipline writes each thread exactly once, so no thread can be duplicated or dropped by the distribution (the multiset assertion in the boost matrix); no partial state is observable because every intermediate is a legal queue state.
    pub fn boost_all(&mut self) {
        let mut cursor: usize = 0;
        for source in 1..PRIORITY_LEVELS {
            while usize::from(self.lens[source]) > 0 && cursor < source {
                while cursor < source && usize::from(self.lens[cursor]) >= CAPACITY_PER_LEVEL {
                    cursor += 1;
                }
                if cursor >= source {
                    break;
                }
                let tid = self.ring_pop(source);
                self.ring_push(cursor, tid);
            }
        }
    }

    /// True when the queue holds at least one thread a balancer may take.
    // CEP:ID: CS-a67
    // CEP:WHAT: Reports whether any runnable thread is available to steal.
    // CEP:WHY: design.md 3.4 load balancing and work stealing; a balancer needs an O(1) predicate to poll source queues before committing to the steal path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over the accounting counter.
    // CEP:ASSUMES: The leave-one policy (do not empty a source CPU) is the caller's decision, made with runnable_count; this predicate reports availability only.
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: cargo test -p civ-sched test_steal_exactness_transactionality_watermark.
    // CEP:SECURITY: Leaks only availability, not identifiers or levels.
    pub fn can_steal(&self) -> bool {
        self.runnable > 0
    }

    /// Removes and returns the single highest-priority thread from this
    /// (source) queue for NUMA-aware balancing; the threads left behind keep
    /// their FIFO order.
    // CEP:ID: CS-a68
    // CEP:WHAT: Steals exactly one thread, the head of the lowest-numbered non-empty level, leaving the rest FIFO-preserved.
    // CEP:WHY: design.md 3.4 work stealing and NUMA-aware load balancing candidates: the balancer takes the best thread the source can spare; the selection shares the single pop_highest path with dequeue so the dispatch contract and the steal contract cannot drift apart.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total and returns None exactly when every level is empty.
    // CEP:ASSUMES: The caller serializes cross-queue access (this queue plus the destination queue) under the design.md 3.5 synchronization increment's locking contract; the model here is single-owner.
    // CEP:COST: O(PRIORITY_LEVELS) occupancy scan plus O(1) ring pop; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_steal_exactness_transactionality_watermark; Kani harness proof_priority_dominance (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: The removed identifier is exactly the head entry of the highest non-empty level; stealing removes at most one entry per call, so a corrupted balancer loop cannot drain a queue silently in one operation.
    pub fn steal_highest(&mut self) -> Option<u64> {
        self.pop_highest()
    }

    /// Total runnable population across all levels (O(1) maintained field).
    // CEP:ID: CS-a69
    // CEP:WHAT: Returns the number of queued threads across all levels.
    // CEP:WHY: design.md 3.4 load balancing and scheduler statistics; per-CPU load comparison needs an O(1) read instead of a per-level sum.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the maintained counter.
    // CEP:ASSUMES: The counter is maintained by the enqueue and pop paths only (enqueue increments, dequeue and steal decrement, demotion and boost preserve it); the invariant runnable == sum of per-level lengths is asserted by the test matrix, and the registered Kani ring harness (RUN RESOURCE-LIMITED in the recorded central run) carries the same assertion.
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: cargo test -p civ-sched accounting assertions across the matrix; Kani harness proof_ring_arithmetic_capacity_invariants (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: Leaks the population count only, which the balancer is entitled to.
    pub fn runnable_count(&self) -> u16 {
        self.runnable
    }

    /// Maximum runnable population observed since construction (O(1)
    /// maintained field; never decreases).
    // CEP:ID: CS-a70
    // CEP:WHAT: Returns the high-water mark of the runnable population since construction.
    // CEP:WHY: design.md 3.4 scheduler statistics; sizing (backing capacity planning) needs the observed peak, not the instantaneous count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the maintained counter.
    // CEP:ASSUMES: The watermark updates only on successful enqueue and never decreases; there is no reset operation (a new queue is the reset).
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: cargo test -p civ-sched watermark assertions in test_steal_exactness_transactionality_watermark.
    // CEP:SECURITY: Leaks the peak count only, which the statistics consumer is entitled to.
    pub fn watermark(&self) -> u16 {
        self.watermark
    }

    /// Occupancy of one level (O(1) maintained field).
    // CEP:WHAT: Returns the number of threads queued at one level.
    // CEP:WHY: design.md 3.4 scheduler statistics and per-level diagnostics; the per-level counts are the input to level-class tuning during the measured selection (ticket CEP-95).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns SchedError::LevelOutOfRange when level >= PRIORITY_LEVELS; no state is touched.
    // CEP:ASSUMES: The level argument is untrusted (any u8).
    // CEP:COST: O(1); one bounds check and one counter read.
    // CEP:EVIDENCE: cargo test -p civ-sched per-level assertions across the matrix.
    // CEP:SECURITY: Untrusted level input fails closed with a typed error.
    pub fn level_len(&self, level: u8) -> Result<u16, SchedError> {
        let level_index = usize::from(level);
        if level_index >= PRIORITY_LEVELS {
            return Err(SchedError::LevelOutOfRange);
        }
        Ok(self.lens[level_index])
    }

    /// Complete read-only state witness for the transactionality property:
    /// (runnable, watermark, heads, lens, slots).
    // CEP:WHAT: Returns the complete queue state as a read-only snapshot (counters, ring metadata, slot slice).
    // CEP:WHY: The transactionality property compares state after a failed operation against state before it, field by field and slot by slot; integration tests sit outside the crate boundary, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1) counters and metadata copy plus one borrowed slice.
    // CEP:EVIDENCE: cargo test -p civ-sched transactionality assertions across the matrix.
    // CEP:SECURITY: Exposes queue internals to the test boundary only as a read; no identifier is disclosed that the caller did not enqueue.
    #[inline]
    pub fn state(
        &self,
    ) -> (
        u16,
        u16,
        [u16; PRIORITY_LEVELS],
        [u16; PRIORITY_LEVELS],
        &[u64],
    ) {
        (
            self.runnable,
            self.watermark,
            self.heads,
            self.lens,
            self.slots,
        )
    }

    /// Finds a thread's level and offset within that level, or None.
    // CEP:WHAT: Locates a thread identifier in the queue, returning its level and ring offset.
    // CEP:WHY: The uniqueness check of enqueue and the membership check of demote both need the exact position; one scan serves both so the two invariants cannot disagree.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when the identifier is absent.
    // CEP:ASSUMES: Ring metadata satisfies the head and length invariants (guaranteed by construction and every public operation).
    // CEP:COST: O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) worst case (one full pass over every live slot, in level order); allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_duplicate_enqueue_refused, test_demotion_preserves_membership.
    // CEP:SECURITY: Reads only; a forged identifier simply misses.
    fn locate(&self, tid: u64) -> Option<(usize, usize)> {
        let mut level = 0;
        while level < PRIORITY_LEVELS {
            if let Some(offset) = self.level_offset(level, tid) {
                return Some((level, offset));
            }
            level += 1;
        }
        None
    }

    /// Finds a thread's offset within one level's live ring, or None.
    // CEP:WHAT: Probes one level's live ring entries for a thread identifier.
    // CEP:WHY: Splitting the per-level probe from the level loop keeps each function inside the lint's single-function statement budget while the scan logic stays single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when the identifier is absent from the level.
    // CEP:ASSUMES: Ring indices are reduced modulo CAPACITY_PER_LEVEL, so the probe is total even under corrupted metadata.
    // CEP:COST: O(CAPACITY_PER_LEVEL) worst case per level; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_duplicate_enqueue_refused, test_demotion_preserves_membership.
    // CEP:SECURITY: Reads only; a forged identifier simply misses.
    fn level_offset(&self, level: usize, tid: u64) -> Option<usize> {
        let head = usize::from(self.heads[level]);
        let len = usize::from(self.lens[level]);
        let base = level * CAPACITY_PER_LEVEL;
        let mut offset = 0;
        while offset < len {
            if self.slots[base + (head + offset) % CAPACITY_PER_LEVEL] == tid {
                return Some(offset);
            }
            offset += 1;
        }
        None
    }

    /// Removes the head of the lowest-numbered non-empty level.
    // CEP:WHAT: The shared selection path of dequeue and steal_highest.
    // CEP:WHY: One selection path keeps the dispatch contract and the steal contract identical by construction; a future balancer bias would fork here, at a single audited point.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None exactly when every level is empty.
    // CEP:ASSUMES: The occupancy counters satisfy len <= CAPACITY_PER_LEVEL (capacity invariant).
    // CEP:COST: O(PRIORITY_LEVELS) scan plus O(1) pop and accounting.
    // CEP:EVIDENCE: cargo test -p civ-sched drain and steal scenarios; Kani harness proof_priority_dominance (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: The removed identifier is exactly the head of the highest non-empty level.
    fn pop_highest(&mut self) -> Option<u64> {
        for level in 0..PRIORITY_LEVELS {
            if self.lens[level] > 0 {
                let tid = self.ring_pop(level);
                self.runnable = self.runnable.saturating_sub(1);
                return Some(tid);
            }
        }
        None
    }

    /// Writes one thread identifier at a level's ring tail.
    ///
    /// Precondition (enforced by every caller): the level's length is below
    /// `CAPACITY_PER_LEVEL`.
    // CEP:WHAT: The ring push primitive for one level.
    // CEP:WHY: Single-sourcing the ring arithmetic makes the capacity invariant checkable at one point (the registered Kani harness proof_ring_arithmetic_capacity_invariants, RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the capacity precondition is the caller's checked contract (enqueue checks capacity, demote checks the destination, boost_all checks the population guard).
    // CEP:ASSUMES: len < CAPACITY_PER_LEVEL on entry; head is any u16 (the index is reduced modulo the capacity, so corrupted metadata cannot escape the level region).
    // CEP:COST: O(1); one modulo, one store, one saturating add.
    // CEP:EVIDENCE: every enqueue, demote, and boost path in the test matrix.
    // CEP:SECURITY: The modulo reduction bounds every store index into the level's owned region even under corrupted head metadata.
    pub(crate) fn ring_push(&mut self, level: usize, tid: u64) {
        let head = usize::from(self.heads[level]);
        let len = usize::from(self.lens[level]);
        let index = level * CAPACITY_PER_LEVEL + (head + len) % CAPACITY_PER_LEVEL;
        self.slots[index] = tid;
        self.lens[level] = self.lens[level].saturating_add(1);
    }

    /// Removes and returns one level's ring head, clearing the vacated slot.
    // CEP:WHAT: The ring pop primitive for one level.
    // CEP:WHY: Single-sourced ring arithmetic for the dequeue, demote-drain, steal, and boost paths; clearing the vacated slot keeps queue states byte-comparable and never discloses stale identifiers.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function: a zero length saturates to zero (the popped value is a cleared slot, meaningless but harmless), documented for the corrupted-metadata proof.
    // CEP:ASSUMES: Callers pop only non-empty levels for meaningful results; head is any u16 (the index is reduced modulo the capacity).
    // CEP:COST: O(1); one modulo, one load, one clear store, one head advance, one saturating sub.
    // CEP:EVIDENCE: every dequeue, steal, and boost path in the test matrix; Kani harness proof_ring_arithmetic_capacity_invariants (RUN RESOURCE-LIMITED in the recorded central run).
    // CEP:SECURITY: The modulo reduction bounds every load and store index into the level's owned region even under corrupted head metadata.
    pub(crate) fn ring_pop(&mut self, level: usize) -> u64 {
        let head = usize::from(self.heads[level]);
        let index = level * CAPACITY_PER_LEVEL + head % CAPACITY_PER_LEVEL;
        let tid = self.slots[index];
        self.slots[index] = 0;
        self.heads[level] = ((head + 1) % CAPACITY_PER_LEVEL) as u16;
        self.lens[level] = self.lens[level].saturating_sub(1);
        tid
    }

    /// Removes the entry at `offset` within a level, shifting its successors
    /// toward the head so the remaining order is preserved.
    // CEP:WHAT: The ring middle-removal primitive for demotion.
    // CEP:WHY: Demotion must preserve the FIFO order of every thread left behind; the successor shift is the allocation-free way to do that in a flat ring.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function: an offset at or past the length clears the head slot and saturates the length (callers pass only offsets returned by locate).
    // CEP:ASSUMES: offset < len for meaningful results (locate's contract); the vacated tail slot is cleared to keep states byte-comparable.
    // CEP:COST: O(len) in-ring moves (at most one level region); allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-sched test_demotion_preserves_membership.
    // CEP:SECURITY: Moves only successors of the removed offset; no entry can be duplicated or dropped by the shift (asserted by the demotion membership test).
    fn remove_at(&mut self, level: usize, offset: usize) -> u64 {
        let head = usize::from(self.heads[level]);
        let base = level * CAPACITY_PER_LEVEL;
        let removed = self.slots[base + (head + offset) % CAPACITY_PER_LEVEL];
        let tail_offset = self.shift_left(level, offset);
        self.slots[base + (head + tail_offset) % CAPACITY_PER_LEVEL] = 0;
        self.lens[level] = self.lens[level].saturating_sub(1);
        removed
    }

    /// Shifts a level's successors of `offset` one slot toward the head and
    /// returns the offset of the vacated tail slot.
    // CEP:WHAT: The successor-shift half of ring middle removal.
    // CEP:WHY: Splitting the shift keeps the removal primitive's statement count inside the lint's single-function budget while the two halves stay separately auditable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function for any offset (a shift of zero entries returns the offset unchanged).
    // CEP:ASSUMES: Ring indices are reduced modulo the capacity, so the shift is total even under corrupted metadata.
    // CEP:COST: O(len - offset) slot moves.
    // CEP:EVIDENCE: cargo test -p civ-sched test_demotion_preserves_membership.
    // CEP:SECURITY: Writes stay inside the level's owned region by the modulo reduction.
    fn shift_left(&mut self, level: usize, offset: usize) -> usize {
        let head = usize::from(self.heads[level]);
        let len = usize::from(self.lens[level]);
        let base = level * CAPACITY_PER_LEVEL;
        let mut cursor = offset;
        while cursor + 1 < len {
            let from = base + (head + cursor + 1) % CAPACITY_PER_LEVEL;
            self.slots[base + (head + cursor) % CAPACITY_PER_LEVEL] = self.slots[from];
            cursor += 1;
        }
        cursor
    }
}
