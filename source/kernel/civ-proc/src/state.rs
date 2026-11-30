// CEP:FILE: source/kernel/civ-proc/src/state.rs
// CEP:WHAT: The process lifecycle state enumeration and the legal-transition predicate (design.md 3.2 process object, termination, suspension, resumption).
// CEP:WHY: design.md 3.2 names process creation, destruction, termination, suspension, and resumption as state-machine components; one closed state set plus one total transition predicate makes illegal transitions typed failures instead of undefined behavior.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The predicate is total; illegal transitions are false results, not errors of the predicate itself.
// CEP:ASSUMES: The lifecycle is the five-state subset Ready/Running/Blocked/Suspended/Terminated; scheduling classes, priorities, and per-CPU run queues (design.md 3.4) are later increments and are declared UNDEFINED here.
// CEP:COST: O(1) per transition check; one enum discriminant comparison per arm.
// CEP:EVIDENCE: unit tests transition_* in source/kernel/civ-proc/tests/process_tests.rs; Kani proof proof_process_state_machine_total.
// CEP:SECURITY: The transition predicate is the lifecycle authority (design.md 3.2 process termination); every illegal transition is refused with a typed error at the table layer.

//! Process lifecycle state.

/// One process lifecycle state (design.md 3.2).
///
/// The legal transitions are: create to `Ready`; `Ready` to `Running`
/// (dispatch); `Running` to `Ready` (yield), `Blocked` (block), or
/// `Suspended` (suspend); `Blocked` to `Ready` (unblock) or `Suspended`
/// (suspend); `Ready`, `Running`, or `Blocked` to `Terminated` (exit);
/// `Suspended` to `Ready` (resume) or `Terminated` (exit). `Terminated` is
/// final until the slot is destroyed and reused.
// CEP:WHAT: The closed five-state lifecycle enumeration of the process manager.
// CEP:WHY: A closed state set makes every lifecycle position nameable and every illegal transition a typed failure (design.md 3.2; standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The five-state lifecycle is the declared subset; scheduling classes and CPU affinity (design.md 3.4) are UNDEFINED at this increment.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests transition_* in tests/process_tests.rs; Kani proof proof_process_state_machine_total.
// CEP:SECURITY: Lifecycle states are the termination authority's vocabulary; private mutation keeps transitions table-checked.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProcessState {
    /// Created and runnable, waiting for the CPU.
    Ready,
    /// Currently executing on a CPU.
    Running,
    /// Waiting for an event; cannot run until unblocked.
    Blocked,
    /// Administratively stopped; cannot run until resumed.
    Suspended,
    /// Exited; exit status is final; the slot may be destroyed.
    Terminated,
}

impl ProcessState {
    /// True when the state is a live state a process can be resumed,
    /// dispatched, or awaited from; false only for `Terminated`.
    // CEP:WHAT: Reports whether the state is a live (non-terminated) state.
    // CEP:WHY: Exit and destroy treat live states uniformly; one predicate keeps the classification total and single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: unit tests transition_exit_* in tests/process_tests.rs.
    #[inline]
    pub const fn is_live(self) -> bool {
        !matches!(self, ProcessState::Terminated)
    }

    /// The legal-transition predicate for the lifecycle (see the enum docs).
    // CEP:WHAT: Decides whether the transition from one state to another is legal.
    // CEP:WHY: design.md 3.2 requires explicit suspension, resumption, and termination semantics; one total predicate makes the whole lifecycle machine checkable and provable at a single point.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; illegal transitions are false results; the table layer classifies them as IllegalTransition.
    // CEP:ASSUMES: The five-state lifecycle subset (see ProcessState docs); scheduling-class transitions (design.md 3.4) are UNDEFINED.
    // CEP:COST: O(1); at most two comparisons per arm.
    // CEP:EVIDENCE: unit tests transition_* in tests/process_tests.rs; Kani proof proof_process_state_machine_total.
    // CEP:SECURITY: The predicate is the lifecycle authority; no state change bypasses it.
    #[inline]
    pub const fn can_transition(self, target: ProcessState) -> bool {
        use ProcessState::{Blocked, Ready, Running, Suspended, Terminated};
        match (self, target) {
            // Dispatch and yield between runnable states.
            (Ready, Running) => true,
            (Running, Ready) => true,
            // Blocking and unblocking.
            (Running, Blocked) => true,
            (Blocked, Ready) => true,
            // Suspension from every live state, resumption to Ready.
            (Ready, Suspended) => true,
            (Running, Suspended) => true,
            (Blocked, Suspended) => true,
            (Suspended, Ready) => true,
            // Termination from every live state.
            (Ready, Terminated) => true,
            (Running, Terminated) => true,
            (Blocked, Terminated) => true,
            (Suspended, Terminated) => true,
            // Everything else, including leaving Terminated, is illegal.
            _ => false,
        }
    }
}

impl core::fmt::Display for ProcessState {
    // CEP:ID: CS-c01
    // CEP:WHAT: Renders the state as a fixed, allocation-free name.
    // CEP:WHY: Authority diagnostics must be readable without heap formatting (standards 25.3.1); the fixed names keep audit logs meaningful (design.md 3.2 process exit status).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all variants; writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract.
    // CEP:COST: O(fixed name length); no allocation.
    // CEP:EVIDENCE: unit test test_process_state_display in tests/process_tests.rs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            ProcessState::Ready => "ready",
            ProcessState::Running => "running",
            ProcessState::Blocked => "blocked",
            ProcessState::Suspended => "suspended",
            ProcessState::Terminated => "terminated",
        };
        f.write_str(name)
    }
}
