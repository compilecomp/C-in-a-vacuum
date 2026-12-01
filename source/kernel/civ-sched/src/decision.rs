// CEP:FILE: source/kernel/civ-sched/src/decision.rs
// CEP:WHAT: The preemption decision type and the quantum tick accounting function on_tick: the pure, queue-state-free policy that maps the running level and the consumed slice to Keep versus PreemptToNext.
// CEP:WHY: design.md 3.4 names time accounting and preemption as scheduler components; isolating the decision in one total function with no queue state gives the dispatcher a single provable policy point and keeps the queue model free of a time source (the caller passes tick counts, design.md 3.4 candidate model).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: on_tick is total and has no error channel by design (the caller's re-entry path enqueue is the fail-closed validator); an out-of-range level or a consumed slice at or past the quantum returns PreemptToNext, so an unvalidated level can never extend a running slice.
// CEP:ASSUMES: The caller owns the time source (timer ticks); consumed_in_slice counts ticks since the current thread entered the CPU; QUANTUM is a named target configuration value (standards Law 7) fixed at 4 ticks for this candidate.
// CEP:COST: O(1); at most two comparisons over the two arguments; no memory access, no allocation.
// CEP:EVIDENCE: unit test test_quantum_boundary_decisions in source/kernel/civ-sched/tests/sched_tests.rs; Kani proof proof_on_tick_total_and_exact.
// CEP:SECURITY: Both arguments are untrusted caller-supplied counts; the fail-closed arm returns PreemptToNext so a forged level index cannot buy extra CPU time (design.md CIV-REQ-004 concurrency invariants).

//! Quantum-based preemption decision.

use crate::run_queue::PRIORITY_LEVELS;

/// Ticks one thread may consume before preemption (the slice length).
// CEP:WHAT: The per-slice quantum in ticks.
// CEP:WHY: design.md 3.4 time accounting; one named constant instead of a scattered literal (standards Law 7) keeps the starvation bound formula closed-form over named values.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: One tick is one timer interrupt period; the value 4 is the declared candidate baseline (interactive latency against throughput), revisable only by the measured selection (design.md 3.4, ticket CEP-95).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: pinned by test_quantum_boundary_decisions in tests/sched_tests.rs and Kani harness proof_on_tick_total_and_exact.
pub const QUANTUM: u16 = 4;

/// The dispatch decision after one tick of accounting.
///
/// The caller acts on the decision with its own context switch: `Keep`
/// continues the slice, `PreemptToNext` removes the thread from the CPU and
/// re-enters it at the next-lower level (the bottom level re-enters at its
/// own tail; see `RunQueue::demote`).
// CEP:WHAT: The closed two-variant preemption decision.
// CEP:WHY: design.md 3.4 preemption; a closed decision set makes the tick policy total and provable at one point instead of spread across dispatch paths.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The decision names the caller's re-entry contract (demote or enqueue at the next level); the queue itself is not consulted.
// CEP:COST: O(1) comparisons; Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_quantum_boundary_decisions; Kani harness proof_on_tick_total_and_exact.
// CEP:SECURITY: The decision never extends a slice for an unvalidated level (fail-closed arm in on_tick).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Keep running the current thread: the slice is not exhausted and the level is valid.
    Keep,
    /// Preempt the current thread; its re-entry point is the next-lower level, or the bottom level's own tail at the bottom.
    PreemptToNext,
}

/// Quantum tick accounting: the preemption decision for one tick.
///
/// Linearization point: the evaluation of `consumed_in_slice >= QUANTUM` at
/// call entry. The function reads no queue state and writes nothing, so the
/// decision is total and stable under replay: for fixed arguments the
/// returned decision is identical at every call site and every instant. The
/// caller applies the decision atomically with its own context switch; the
/// consumed counter belongs to the single CPU that owns the running thread
/// (design.md 3.4 per-CPU model).
// CEP:ID: CS-a64
// CEP:WHAT: Decides Keep versus PreemptToNext from the running level and the consumed slice, fail-closed on invalid levels.
// CEP:WHY: design.md 3.4 time accounting and preemption; one pure policy point lets the dispatcher, the tests, and the Kani harness share the exact same decision function instead of re-deriving the quantum rule at each dispatch site.
// CEP:STATUS: complete
// CEP:FAILURE: none; the function is total over all (u8, u16) pairs and has no error channel by design: an out-of-range level returns PreemptToNext (fail closed) and the caller's enqueue or demote path is the typed validator that follows.
// CEP:ASSUMES: consumed_in_slice is the caller's tick count since the current thread entered the CPU; the level argument is untrusted (any u8); the caller honors the decision before the next tick.
// CEP:COST: O(1); at most two comparisons; no allocation, no locks, no I/O.
// CEP:EVIDENCE: unit test test_quantum_boundary_decisions in tests/sched_tests.rs; Kani harness proof_on_tick_total_and_exact.
// CEP:SECURITY: A forged level index (threat model untrusted arguments) fails closed to PreemptToNext, so invalid input can only release the CPU, never extend a slice (design.md CIV-REQ-004).
pub fn on_tick(current_level: u8, consumed_in_slice: u16) -> Decision {
    if usize::from(current_level) >= PRIORITY_LEVELS {
        return Decision::PreemptToNext;
    }
    if consumed_in_slice >= QUANTUM {
        return Decision::PreemptToNext;
    }
    Decision::Keep
}
