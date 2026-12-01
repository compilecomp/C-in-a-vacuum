// CEP:FILE: source/kernel/civ-thread/src/state.rs
// CEP:WHAT: The thread lifecycle state enumeration and the total legal-transition predicate (design.md 3.3 thread object, creation, destruction, blocking, waking, cancellation).
// CEP:WHY: design.md 3.3 names thread creation, destruction, blocking, waking, and cancellation as state-machine components; one closed state set plus one total transition predicate makes illegal transitions typed failures instead of undefined behavior, and the terminal states make cancellation and reaping refusals exact.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The predicate is total; illegal transitions are false results, not errors of the predicate itself.
// CEP:ASSUMES: The lifecycle is the six-state subset Embryo/Ready/Running/Blocked/Exited/Reaped with the exit code carried in the Exited variant and the block reason in the Blocked variant; scheduler priority classes, per-CPU run queues, and wait-queue membership (design.md 3.4, 3.5) are later increments and are declared UNDEFINED here.
// CEP:COST: O(1) per transition check; at most two discriminant comparisons per arm.
// CEP:EVIDENCE: unit tests test_full_lifecycle_walk, test_cancel_semantics_and_refusals in source/kernel/civ-thread/tests/thread_lifecycle_tests.rs; Kani harness proof_thread_state_machine_total in source/kernel/civ-thread/src/proofs.rs.
// CEP:SECURITY: The transition predicate is the lifecycle authority (design.md 3.3 thread destruction); every illegal transition is refused with a typed error at the table layer, and no state change bypasses it.

//! Thread lifecycle state.

use crate::block::BlockReason;

/// One thread lifecycle state (design.md 3.3).
///
/// The legal transitions are: `Embryo` to `Ready` (admission) or `Exited`
/// (teardown before admission); `Ready` to `Running` (dispatch) or `Exited`
/// (exit or cancellation); `Running` to `Ready` (preemption), `Blocked`
/// (voluntary block), or `Exited` (exit or cancellation); `Blocked` to
/// `Ready` (wake) or `Exited` (cancellation of a waiter); `Exited` to
/// `Reaped` (destruction of the thread object). `Exited` and `Reaped` are
/// terminal: nothing leaves them through the predicate, and `Reaped` is the
/// slot state the reaper frees.
// CEP:WHAT: The closed six-state lifecycle enumeration of the thread manager, carrying the block reason and the exit code.
// CEP:WHY: A closed state set with data-carrying variants makes every lifecycle position nameable and every illegal transition a typed failure (design.md 3.3; standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The six-state lifecycle is the declared subset; scheduling classes and run-queue membership (design.md 3.4) are UNDEFINED at this increment.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests transition walk in tests/thread_lifecycle_tests.rs; Kani harness proof_thread_state_machine_total.
// CEP:SECURITY: Lifecycle states are the cancellation and destruction authority's vocabulary; private mutation keeps transitions table-checked.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ThreadState {
    /// Created but not yet admitted to the run queue.
    Embryo,
    /// Runnable, waiting for a CPU.
    Ready,
    /// Currently executing on a CPU.
    Running,
    /// Waiting for an event; cannot run until woken.
    Blocked {
        /// Which wait class the thread is blocked in.
        reason: BlockReason,
    },
    /// Execution finished (voluntary exit or cancellation); the exit code is final; the thread object may be destroyed.
    Exited {
        /// The recorded exit code; `CANCELLED_EXIT_CODE` marks cancellation.
        code: u64,
    },
    /// Thread object destroyed; only the slot remains until it is reaped.
    Reaped,
}

impl ThreadState {
    /// The number of declared states; the discriminant modulus of the model.
    // CEP:WHAT: The count of lifecycle-state variants.
    // CEP:WHY: Kani harnesses map symbolic discriminants onto the closed variant set; one named count keeps the modulus in lockstep with the enum instead of a scattered literal (standards Law 7).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The count equals the variant count; enforced by construction in this file.
    // CEP:COST: compile-time only.
    // CEP:EVIDENCE: Kani harness proof_thread_state_machine_total uses the modulus over all states.
    pub const STATE_COUNT: u8 = 6;

    /// True when the state is terminal (`Exited` or `Reaped`); a terminal
    /// thread is never dispatched, blocked, woken, migrated, or cancelled.
    // CEP:WHAT: Reports whether the state is terminal.
    // CEP:WHY: Cancellation, migration, and accounting treat terminal states uniformly; one predicate keeps the classification total and single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); at most two discriminant comparisons.
    // CEP:EVIDENCE: unit tests test_cancel_semantics_and_refusals, test_migration_tls_and_context in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
    #[inline]
    pub const fn is_terminal(self) -> bool {
        matches!(self, ThreadState::Exited { .. } | ThreadState::Reaped)
    }

    /// The legal-transition predicate for the lifecycle (see the enum docs).
    // CEP:ID: CS-a60
    // CEP:WHAT: Decides whether the transition from one state to another is legal.
    // CEP:WHY: design.md 3.3 requires explicit creation, blocking, waking, cancellation, and destruction semantics; one total predicate makes the whole lifecycle machine checkable and provable at a single point, and data-carrying variants make the exit code and block reason travel with the state atomically.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; illegal transitions are false results; the table layer classifies them as IllegalTransition and leaves the state unchanged.
    // CEP:ASSUMES: The six-state lifecycle subset (see ThreadState docs); scheduler-driven transitions beyond the machine (design.md 3.4) are UNDEFINED.
    // CEP:COST: O(1); at most two comparisons per arm.
    // CEP:EVIDENCE: unit tests test_full_lifecycle_walk, test_cancel_semantics_and_refusals in tests/thread_lifecycle_tests.rs; Kani harness proof_thread_state_machine_total.
    // CEP:SECURITY: The predicate is the lifecycle authority; no state change bypasses it, and terminal states refuse every operation that would revive a dead thread.
    #[inline]
    pub const fn can_transition(self, target: ThreadState) -> bool {
        match (self, target) {
            // Admission of a newly created thread.
            (ThreadState::Embryo, ThreadState::Ready) => true,
            // Dispatch and preemption between runnable states.
            (ThreadState::Ready, ThreadState::Running) => true,
            (ThreadState::Running, ThreadState::Ready) => true,
            // Blocking a running thread; waking a blocked thread.
            (ThreadState::Running, ThreadState::Blocked { .. }) => true,
            (ThreadState::Blocked { .. }, ThreadState::Ready) => true,
            // Exit or cancellation from every non-terminal state.
            (ThreadState::Embryo, ThreadState::Exited { .. }) => true,
            (ThreadState::Ready, ThreadState::Exited { .. }) => true,
            (ThreadState::Running, ThreadState::Exited { .. }) => true,
            (ThreadState::Blocked { .. }, ThreadState::Exited { .. }) => true,
            // Destruction of the exited thread object.
            (ThreadState::Exited { .. }, ThreadState::Reaped) => true,
            // Everything else, including entering Embryo, dispatching an
            // embryo, blocking a non-running thread, destroying a live
            // thread, and leaving the terminal states, is illegal.
            _ => false,
        }
    }
}

impl core::fmt::Display for ThreadState {
    // CEP:WHAT: Renders the state as a fixed, allocation-free class name.
    // CEP:WHY: Authority diagnostics must be readable without heap formatting (standards 25.3.1); the fixed names keep audit logs meaningful (design.md 3.3 destruction and cancellation).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all variants; writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract.
    // CEP:COST: O(fixed name length); no allocation.
    // CEP:EVIDENCE: unit test test_accounting_and_error_display in tests/thread_resource_tests.rs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            ThreadState::Embryo => "embryo",
            ThreadState::Ready => "ready",
            ThreadState::Running => "running",
            ThreadState::Blocked { .. } => "blocked",
            ThreadState::Exited { .. } => "exited",
            ThreadState::Reaped => "reaped",
        };
        f.write_str(name)
    }
}
