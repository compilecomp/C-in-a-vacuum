// CEP:FILE: source/kernel/civ-thread/src/table.rs
// CEP:WHAT: The thread table state machine over a caller-provided backing store: generational thread identifiers, an intrusive free list, the six-state lifecycle transitions, cancellation, destruction, reaping, stack and ownership recording, the deschedule-edge context discipline (a saved register context is required to preempt or block and is consumed by dispatch), and the read-only state witness.
// CEP:WHY: design.md 3.3 requires a thread object, thread identifier allocator, thread creation, destruction, blocking, waking, cancellation, and accounting; centralizing the lifecycle in one checked state machine makes the thread boundary single-gated and provable, and the reaper's generation advance makes every outstanding identifier for a reaped slot fail closed exactly like the process manager's destruction semantics.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error (ThreadError) instead of panicking; failed operations leave the table state unchanged; no allocation; no I/O.
// CEP:ASSUMES: Generation counters are u64 masked to the 48 identifier bits and advance only on reap (after 2^48 reaps of one slot the generation wraps and a pre-wrap identifier with generation zero can alias; residual declared in the crate docs, threat class TM-3); the table is single-owner, not Sync/Send beyond the backing store's autotraits; the context-generation counter is table-global, monotonic, and never re-issues, so no frame from an earlier save or another thread ever validates (the context model's generational discipline, src/context.rs).
// CEP:COST: spawn, reap, and every lifecycle transition O(1) via the intrusive free list; construction O(capacity); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-thread/tests/thread_lifecycle_tests.rs, tests/thread_resource_tests.rs, and tests/thread_context_tests.rs; Kani harnesses in source/kernel/civ-thread/src/proofs.rs and src/proofs/context.rs; registry entries CS-a51 through CS-a59 and CS-a170 through CS-a175.
// CEP:SECURITY: This is the thread boundary of the execution model (design.md 3.3): thread identifiers are untrusted u64 values, every lifecycle transition is predicate-checked, terminal states refuse cancellation, migration, and accounting, and a reaped slot's outstanding identifiers fail closed.

//! Thread table state machine.

use crate::block::BlockReason;
use crate::context::RegisterContext;
use crate::entry::ThreadEntry;
use crate::error::ThreadError;
use crate::id::{ThreadId, GENERATION_MASK, MAX_TABLE_CAPACITY};
use crate::stack::ThreadStack;
use crate::state::ThreadState;
use crate::tls::TlsStore;

/// The exit code recorded when a thread is cancelled rather than exiting
/// voluntarily (design.md 3.3 thread cancellation).
// CEP:WHAT: The reserved cancellation exit code constant.
// CEP:WHY: Cancellation must be distinguishable from voluntary exit in the Exited state; one reserved code keeps the distinction single-sourced, and the reserved value is documented so callers can avoid colliding with it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The exit-code space is caller-defined except this reserved value; a voluntary exit that happens to pass the same value is indistinguishable from cancellation by code alone (documented in the cancel operation's failure list).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_cancel_semantics_and_refusals in tests/thread_lifecycle_tests.rs.
pub const CANCELLED_EXIT_CODE: u64 = u64::MAX;

/// The thread table over a caller-provided backing store.
// CEP:WHAT: The thread table state machine: identifier allocation, lifecycle transitions, cancellation, destruction, reaping, and the state witness.
// CEP:WHY: Centralizing the lifecycle in one checked state machine makes the thread boundary single-gated and provable (design.md 3.3); the reaper's generation advance makes identifier reuse fail closed for every outstanding copy of an old identifier.
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave state unchanged.
// CEP:ASSUMES: Single-owner access; capacity within the identifier-encoding ceiling (validated at construction); the context-generation counter issues the table-global monotonic generations the context model validates frames against.
// CEP:COST: spawn, reap, and every lifecycle transition O(1) via the intrusive free list; construction O(capacity); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/thread_lifecycle_tests.rs, tests/thread_resource_tests.rs, and tests/thread_context_tests.rs; Kani harnesses in src/proofs.rs and src/proofs/context.rs; registry entries CS-a51 through CS-a59 and CS-a170 through CS-a175.
// CEP:SECURITY: The thread boundary of the execution model (design.md 3.3); the scheduler (design.md 3.4) and the real register access behind the context model (ticket CEP-92's port residual) are declared in the crate docs.
#[derive(Debug)]
pub struct ThreadTable<'a> {
    // Crate-visible for the CEP-SMT-01 transactionality state witness, the
    // concern-file impl blocks, and the Kani harnesses.
    pub(crate) slots: &'a mut [ThreadEntry],
    pub(crate) allocated: u64,
    pub(crate) free_head: Option<u16>,
    pub(crate) context_seq: u64,
}

impl<'a> ThreadTable<'a> {
    /// Validates the backing store, initializes every slot, and builds the
    /// free chain.
    // CEP:ID: CS-a51
    // CEP:WHAT: Constructs a thread table over a caller-provided slot backing store.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the fused initialization-and-chain pass discharges the no-phantom-thread obligation for caller-supplied memory (design.md 0.3 analog of the process table contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns ThreadError::InvalidArgument for a zero-length backing store or one longer than MAX_TABLE_CAPACITY (the identifier-encoding ceiling); no state exists on error.
    // CEP:ASSUMES: The caller owns the backing store exclusively for the table's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(capacity) for the one-time initialization and free-chain pass; O(1) validation.
    // CEP:EVIDENCE: cargo test -p civ-thread test_table_rejects_invalid_backing, test_full_lifecycle_walk.
    // CEP:SECURITY: Backing contents are untrusted; uninitialized memory must never surface as a live thread.
    pub fn new(backing: &'a mut [ThreadEntry]) -> Result<Self, ThreadError> {
        if backing.is_empty() || backing.len() > MAX_TABLE_CAPACITY {
            return Err(ThreadError::InvalidArgument);
        }
        let mut head: Option<u16> = None;
        for (index, slot) in backing.iter_mut().enumerate().rev() {
            *slot = ThreadEntry::empty();
            slot.next_free = head;
            head = Some(index as u16);
        }
        Ok(Self {
            slots: backing,
            allocated: 0,
            free_head: head,
            context_seq: 0,
        })
    }

    /// Creates a thread in the Embryo state with the given validated stack,
    /// owning process, and affinity mask, and returns its identifier.
    // CEP:ID: CS-a52
    // CEP:WHAT: Allocates a thread slot, stamps it Embryo with the stack, owner, and affinity, and returns the thread identifier.
    // CEP:WHY: design.md 3.3 thread creation; recording the owner ties the thread to its process boundary (the owner's validity is the process manager's contract, declared as an integration point, not a dependency here), and the affinity is recorded at creation so migration starts from a declared mask.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a zero owner process id or a zero affinity mask, TableFull when no slot is free; state is unchanged on error.
    // CEP:ASSUMES: The owner is an opaque process identifier whose validity the process manager (civ-proc) owns; this table validates only nonzero. The stack is a validated ThreadStack, so its invariants hold by type.
    // CEP:COST: O(1); one free-list pop and twelve field stores in total: ten slot fields, the free-list head, and the accounting increment.
    // CEP:EVIDENCE: cargo test -p civ-thread test_spawn_validates_arguments, test_full_lifecycle_walk, test_forged_tids_fail_closed.
    // CEP:SECURITY: A zero owner or zero affinity is refused because an unowned thread or a thread with no legal CPU would be silently unusable (standards 66.1 silence is a defect).
    pub fn spawn(
        &mut self,
        stack: ThreadStack,
        owner: u64,
        affinity: u64,
    ) -> Result<ThreadId, ThreadError> {
        if owner == 0 {
            return Err(ThreadError::InvalidArgument);
        }
        if affinity == 0 {
            return Err(ThreadError::InvalidArgument);
        }
        let index = self.pop_free()?;
        let slot = &mut self.slots[index as usize];
        slot.state = ThreadState::Embryo;
        slot.owner = owner;
        slot.stack = Some(stack);
        slot.context = RegisterContext::none();
        slot.tls = TlsStore::empty();
        slot.affinity = affinity;
        slot.cpu_tokens = 0;
        slot.block_count = 0;
        slot.wake_count = 0;
        slot.allocated = true;
        self.allocated += 1;
        Ok(ThreadId::pack(index, slot.generation))
    }

    /// Resolves a thread identifier to its lifecycle state.
    // CEP:ID: CS-a53
    // CEP:WHAT: Resolves a thread identifier to its state, failing closed on anything else.
    // CEP:WHY: design.md 3.3 thread object introspection needs a checked resolution; one fail-closed resolution keeps the identifier contract identical to the process manager's lookup.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid; no other outcome exists for any u64 identifier.
    // CEP:ASSUMES: The identifier is an untrusted u64; no assumption is made about its provenance.
    // CEP:COST: O(1); one bounds check, one occupancy check, one generation compare.
    // CEP:EVIDENCE: cargo test -p civ-thread test_forged_tids_fail_closed, test_reap_closes_tid_and_reuse; Kani harness proof_identifier_resolution_fails_closed.
    // CEP:SECURITY: Identifier forgery resistance mirrors the TM-3 class: any u64 either resolves correctly or fails closed.
    pub fn lookup(&self, tid: ThreadId) -> Result<ThreadState, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].state)
    }

    /// Applies a lifecycle transition after resolving and validating it
    /// against the legal-transition predicate.
    // CEP:WHAT: Resolves a thread identifier and applies one lifecycle transition, refusing illegal transitions with a typed error.
    // CEP:WHY: design.md 3.3 requires creation, blocking, waking, cancellation, and destruction semantics as one machine; a single transition core keeps every named transition on one checked, provable path (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid for out-of-range slot indices, TidEmpty for unallocated slots, StaleTid for generation mismatches, IllegalTransition when the predicate refuses the transition; state is unchanged on every error path.
    // CEP:ASSUMES: The identifier is an untrusted u64; the predicate (ThreadState::can_transition) is the sole transition authority.
    // CEP:COST: O(1); three checks, one predicate call, one state write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_cancel_semantics_and_refusals; Kani harness proof_thread_state_machine_total.
    // CEP:SECURITY: The transition predicate is the lifecycle authority (design.md 3.3); bypassing it is impossible through the public API.
    pub fn transition(&mut self, tid: ThreadId, target: ThreadState) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if !self.slots[index].state.can_transition(target) {
            return Err(ThreadError::IllegalTransition);
        }
        self.slots[index].state = target;
        Ok(())
    }

    /// Admits a new thread: Embryo to Ready.
    // CEP:WHAT: Applies the admission transition (Embryo to Ready).
    // CEP:WHY: design.md 3.3 thread creation ends with a runnable thread; naming the admission edge keeps the Embryo state observable and the machine walkable without a hidden auto-transition, and the named operation pins exactly one machine edge (the predicate defines the legal edge set; this operation performs only the Embryo edge).
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits transition's classification exactly; admission of a non-embryo thread is IllegalTransition.
    // CEP:ASSUMES: The scheduler increment (design.md 3.4) will call this at wake-up-new-task time; that contract is UNDEFINED here.
    // CEP:COST: O(1); transition core plus one discriminant check.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk.
    pub fn admit(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state != ThreadState::Embryo {
            return Err(ThreadError::IllegalTransition);
        }
        self.slots[index].state = ThreadState::Ready;
        Ok(())
    }

    /// Dispatches a ready thread: Ready to Running; the saved register
    /// context, if any, is consumed (the registers are on-CPU from here).
    // CEP:WHAT: Applies the dispatch transition (Ready to Running) and consumes the saved register context.
    // CEP:WHY: design.md 3.3 thread waking and the context model meet at dispatch: a running thread holds no saved register context, so the record is cleared with the state change as one mutation; the port reloads the registers through restore_context before this edge (fresh threads carry the port-installed initial context).
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits transition's classification exactly.
    // CEP:ASSUMES: The port reads the saved context before dispatch (restore_context is non-consuming); a fresh thread's first dispatch consumes no context because none was saved (the initial context is the port's makecontext step, recorded as the ticket CEP-92 port residual).
    // CEP:COST: O(1); transition checks plus one context-record write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_migration_tls_and_context, test_context_lifecycle_discipline.
    pub fn dispatch(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if !self.slots[index].state.can_transition(ThreadState::Running) {
            return Err(ThreadError::IllegalTransition);
        }
        let slot = &mut self.slots[index];
        slot.state = ThreadState::Running;
        slot.context = RegisterContext::none();
        Ok(())
    }

    /// Preempts a running thread: Running to Ready; the thread must hold a
    /// saved register context (the capture the port recorded with
    /// save_context), and that context stays saved for the next dispatch.
    // CEP:WHAT: Applies the preemption transition (Running to Ready), refusing the deschedule until the thread holds a saved register context.
    // CEP:WHY: design.md 3.3 blocking and waking both deschedule a running thread, and a descheduled thread must hold its saved registers — a preemption without a recorded capture would silently lose the thread's execution state (standards 66.1 silence is a defect), so the refusal makes the missing capture loud; the named operation pins exactly one machine edge (the predicate defines the legal edge set; this operation performs only the preemption edge), so preempting a non-running thread is refused.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the identifier classification (InvalidTid, TidEmpty, or StaleTid), IllegalTransition when the thread is not Running, ContextMissing when the thread holds no saved register context; state is unchanged on every error path.
    // CEP:ASSUMES: The port captured the registers and recorded them through save_context while the thread was Running (the interrupt-entry capture; the real register access is the ticket CEP-92 port residual); the saved context stays recorded through Ready and Blocked until dispatch consumes it.
    // CEP:COST: O(1); one discriminant check, one context predicate, one state write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_context_lifecycle_discipline, test_context_transactionality.
    pub fn preempt(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state != ThreadState::Running {
            return Err(ThreadError::IllegalTransition);
        }
        if !self.slots[index].context.is_saved() {
            return Err(ThreadError::ContextMissing);
        }
        self.slots[index].state = ThreadState::Ready;
        Ok(())
    }

    /// Blocks a running thread on a wait reason: Running to Blocked{reason};
    /// the thread must hold a saved register context (the capture the port
    /// recorded with save_context), and the block count is incremented.
    // CEP:ID: CS-a54
    // CEP:WHAT: Applies the block transition (Running to Blocked with the wait reason), refusing the deschedule until the thread holds a saved register context, and increments the block count.
    // CEP:WHY: design.md 3.3 thread blocking; the reason travels inside the state so the blocked cause is part of the lifecycle fact, the block count makes the accounting witness exact, and a descheduled thread must hold its saved registers — blocking without a recorded capture would silently lose the thread's execution state (standards 66.1 silence is a defect), so the refusal makes the missing capture loud.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is not Running, ContextMissing when the thread holds no saved register context; state is unchanged on every error path.
    // CEP:ASSUMES: The port captured the registers and recorded them through save_context while the thread was Running; the wait class is the closed BlockReason set, and which wait object the thread waits on is synchronization state, UNDEFINED at this increment; the saved context stays recorded through Blocked until dispatch consumes it.
    // CEP:COST: O(1); transition checks, one context predicate, one saturating add, one field write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_migration_tls_and_context, test_context_lifecycle_discipline.
    // CEP:SECURITY: The reason is classification data; it grants no authority over the wait object.
    pub fn block(&mut self, tid: ThreadId, reason: BlockReason) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        let target = ThreadState::Blocked { reason };
        if !self.slots[index].state.can_transition(target) {
            return Err(ThreadError::IllegalTransition);
        }
        if !self.slots[index].context.is_saved() {
            return Err(ThreadError::ContextMissing);
        }
        let slot = &mut self.slots[index];
        slot.state = target;
        slot.block_count = slot.block_count.saturating_add(1);
        Ok(())
    }

    /// Wakes a blocked thread: Blocked to Ready; the wake count is
    /// incremented.
    // CEP:ID: CS-a55
    // CEP:WHAT: Applies the wake transition (Blocked to Ready) and increments the wake count.
    // CEP:WHY: design.md 3.3 thread waking; the count makes the block/wake accounting witness exact, and the named operation pins exactly one machine edge (the predicate defines the legal edge set; this operation performs only the wake edge), so waking a non-blocked thread is refused.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is not Blocked; state is unchanged on every error path.
    // CEP:ASSUMES: The saved context token remains valid until the thread is dispatched (the registers are not yet loaded).
    // CEP:COST: O(1); one discriminant check, one saturating add, one state write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_accounting_and_error_display.
    pub fn unblock(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if !matches!(self.slots[index].state, ThreadState::Blocked { .. }) {
            return Err(ThreadError::IllegalTransition);
        }
        let slot = &mut self.slots[index];
        slot.state = ThreadState::Ready;
        slot.wake_count = slot.wake_count.saturating_add(1);
        Ok(())
    }

    /// Terminates a thread from any non-terminal state and records the exit
    /// code; the saved register context is scrubbed.
    // CEP:ID: CS-a56
    // CEP:WHAT: Resolves a thread identifier, applies the exit transition from a non-terminal state, records the exit code, and clears the saved register context.
    // CEP:WHY: design.md 3.3 thread destruction begins with termination; recording the code atomically with the state change keeps the final state and its reason one mutation (standards 66.7 forgotten cleanup), and the context scrub guarantees no terminated thread's register image survives into the slot's next use.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is already terminal (Exited or Reaped); state is unchanged on every error path.
    // CEP:ASSUMES: The exit code is unstructured kernel data; interpreting it is the caller's concern. The reserved CANCELLED_EXIT_CODE value is documented in this file. The saved context's frame (caller-owned memory) may physically survive, but its generation no longer validates at restore.
    // CEP:COST: O(1); transition checks, two field writes.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_cancel_semantics_and_refusals, test_context_lifecycle_discipline.
    // CEP:SECURITY: The exit code is readable only while the thread is Exited; destroy discards it, and the context scrub prevents register-image reuse across the slot's lifetime (design.md CIV-REQ-009).
    pub fn exit(&mut self, tid: ThreadId, code: u64) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        let target = ThreadState::Exited { code };
        if !self.slots[index].state.can_transition(target) {
            return Err(ThreadError::IllegalTransition);
        }
        let slot = &mut self.slots[index];
        slot.state = target;
        slot.context = RegisterContext::none();
        Ok(())
    }

    /// Cancels a thread from any non-terminal state, recording the reserved
    /// cancellation exit code; terminal states refuse.
    // CEP:ID: CS-a57
    // CEP:WHAT: Resolves a thread identifier and cancels the thread: non-terminal states transition to Exited{CANCELLED_EXIT_CODE}; Exited and Reaped refuse with IllegalTransition.
    // CEP:WHY: design.md 3.3 thread cancellation; the reserved code keeps cancellation distinguishable from voluntary exit, and the refusal on terminal states makes double-cancellation a typed failure instead of a silent no-op.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is terminal; state is unchanged on every error path.
    // CEP:ASSUMES: The exit-code space is caller-defined except CANCELLED_EXIT_CODE; a voluntary exit passing that exact value is indistinguishable from cancellation by code alone.
    // CEP:COST: O(1); exit core with the fixed code.
    // CEP:EVIDENCE: cargo test -p civ-thread test_cancel_semantics_and_refusals, test_full_lifecycle_walk.
    // CEP:SECURITY: Cancellation is an authority act; it must fail closed on dead threads and never revive a reaped slot.
    pub fn cancel(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        self.exit(tid, CANCELLED_EXIT_CODE)
    }

    /// Destroys an exited thread's object: Exited to Reaped, scrubbing the
    /// stack, saved register context, TLS, affinity, owner, and accounting.
    // CEP:ID: CS-a58
    // CEP:WHAT: Frees the thread object's resources (stack, saved register context, TLS, affinity, owner, accounting) by transitioning Exited to Reaped; the slot stays allocated for the reaper.
    // CEP:WHY: design.md 3.3 thread destruction; separating object destruction from slot reaping keeps the exit code readable until destroy and makes the destruction scrub a single atomic mutation, so a reused slot can never observe a destroyed thread's resources.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is not Exited (destroying a live thread requires exit or cancel first, by design); state is unchanged on every error path.
    // CEP:ASSUMES: The exit code is discarded at destroy (it is readable only in the Exited state); the reaper (reap) is the next and final step; the saved register image is zeroed with the none record, so no register contents survive into slot reuse.
    // CEP:COST: O(1); transition checks plus O(TLS_PAIR_CAPACITY) scrub.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_migration_tls_and_context, test_reap_closes_tid_and_reuse.
    // CEP:SECURITY: The scrub prevents information reuse across slot reuse (design.md CIV-REQ-009): no stack, register image, TLS, or accounting data survives destruction.
    pub fn destroy(&mut self, tid: ThreadId) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if !self.slots[index].state.can_transition(ThreadState::Reaped) {
            return Err(ThreadError::IllegalTransition);
        }
        let slot = &mut self.slots[index];
        slot.state = ThreadState::Reaped;
        slot.owner = 0;
        slot.stack = None;
        slot.context = RegisterContext::none();
        slot.tls.clear();
        slot.affinity = 0;
        slot.cpu_tokens = 0;
        slot.block_count = 0;
        slot.wake_count = 0;
        Ok(())
    }

    /// Reaps a destroyed thread's slot, freeing it and advancing the
    /// generation so every outstanding identifier for the slot fails closed;
    /// returns the freed slot index.
    // CEP:ID: CS-a59
    // CEP:WHAT: Frees a Reaped thread's slot, advancing its generation so every outstanding identifier for it fails closed, and returns the slot index.
    // CEP:WHY: design.md 3.3 thread destruction and the identifier allocator; advancing the generation makes every outstanding copy of the identifier stale and returning the slot to the free list allows reuse that still cannot match old identifiers, mirroring the process manager's revocation contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is not Reaped (the object must be destroyed first, by design); state is unchanged on every error path.
    // CEP:ASSUMES: Generation wrap after 2^48 reaps of one slot can alias a pre-wrap identifier with generation zero; the residual is declared in the crate docs (threat class TM-3), not silently assumed.
    // CEP:COST: O(1); three checks, one masked generation advance, one free-list push.
    // CEP:EVIDENCE: cargo test -p civ-thread test_reap_closes_tid_and_reuse, test_forged_tids_fail_closed; Kani harness proof_reap_closes_identifier.
    // CEP:SECURITY: Reap-closes-access mirrors the mandatory revocation proof (design.md 21); the Kani harness pins the generation mechanism.
    pub fn reap(&mut self, tid: ThreadId) -> Result<u16, ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state != ThreadState::Reaped {
            return Err(ThreadError::IllegalTransition);
        }
        let slot = &mut self.slots[index];
        slot.generation = slot.generation.wrapping_add(1) & GENERATION_MASK;
        slot.allocated = false;
        slot.state = ThreadState::Reaped;
        slot.next_free = self.free_head;
        let freed = tid.slot_index();
        self.free_head = Some(freed);
        self.allocated -= 1;
        Ok(freed)
    }

    /// Resolves an identifier to a live slot index or a typed failure; the
    /// single fail-closed resolution shared by every operation.
    // CEP:WHAT: Validates slot index bounds, occupancy, and generation for one identifier.
    // CEP:WHY: Every table operation resolves the same untrusted identifier the same way; one private primitive keeps the classification identical across the whole surface (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid; total over every u64 identifier.
    // CEP:ASSUMES: The identifier is untrusted (threat model TM-3 class).
    // CEP:COST: O(1); one bounds check, one occupancy check, one generation compare.
    // CEP:EVIDENCE: cargo test -p civ-thread test_forged_tids_fail_closed; Kani harness proof_identifier_resolution_fails_closed.
    pub(crate) fn resolve(&self, tid: ThreadId) -> Result<usize, ThreadError> {
        let index = tid.slot_index() as usize;
        if index >= self.slots.len() {
            return Err(ThreadError::InvalidTid);
        }
        if !self.slots[index].allocated {
            return Err(ThreadError::TidEmpty);
        }
        if self.slots[index].generation != tid.generation() {
            return Err(ThreadError::StaleTid);
        }
        Ok(index)
    }

    /// The exit code of an exited thread.
    // CEP:WHAT: Resolves a thread identifier to the recorded exit code.
    // CEP:WHY: design.md 3.3 exit status; a dedicated accessor keeps the code readable only for the exited thread it belongs to, until destroy discards it.
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits resolve's classification exactly, plus IllegalTransition when the thread is not in the Exited state.
    // CEP:ASSUMES: none beyond resolve.
    // CEP:COST: O(1); resolve plus one discriminant check.
    // CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk, test_cancel_semantics_and_refusals.
    pub fn exit_code(&self, tid: ThreadId) -> Result<u64, ThreadError> {
        let index = self.resolve(tid)?;
        match self.slots[index].state {
            ThreadState::Exited { code } => Ok(code),
            _ => Err(ThreadError::IllegalTransition),
        }
    }

    /// The owning process identifier of a live thread (opaque nonzero u64).
    // CEP:WHAT: Resolves a thread identifier to its owning process identifier.
    // CEP:WHY: design.md 3.3 thread creation records the owner; the read passes the fail-closed resolution so ownership cannot be probed for dead threads.
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits resolve's classification exactly.
    // CEP:ASSUMES: The owner is opaque; its validity is civ-proc's contract (integration point, no dependency here).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_spawn_validates_arguments.
    // CEP:SECURITY: The owner value leaks no process-table internals.
    pub fn owner(&self, tid: ThreadId) -> Result<u64, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].owner)
    }

    /// The stack metadata of a live, not-yet-destroyed thread.
    // CEP:WHAT: Resolves a thread identifier to its stack metadata.
    // CEP:WHY: design.md 3.3 thread stack; the read passes the fail-closed resolution, and a destroyed thread reports StackMissing instead of stale metadata.
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits resolve's classification exactly, plus StackMissing when the thread object holds no stack (destroyed thread).
    // CEP:ASSUMES: A live thread's stack invariants hold by the ThreadStack type.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_spawn_validates_arguments, test_migration_tls_and_context.
    pub fn stack(&self, tid: ThreadId) -> Result<ThreadStack, ThreadError> {
        let index = self.resolve(tid)?;
        match self.slots[index].stack {
            Some(stack) => Ok(stack),
            None => Err(ThreadError::StackMissing),
        }
    }

    /// Complete read-only state witness for the CEP-SMT-01 transactionality
    /// property.
    // CEP:WHAT: Returns the complete table state as a read-only snapshot (counter, free-head, slot slice).
    // CEP:WHY: The CEP-SMT-01 transactionality property compares S1 == S0 over every mutable field; integration tests sit outside the crate boundary, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1); one tuple of existing references.
    // CEP:EVIDENCE: cargo test -p civ-thread transition error-path tests (snapshot comparisons).
    #[inline]
    pub fn state(&self) -> (u64, Option<u16>, &[ThreadEntry]) {
        (self.allocated, self.free_head, self.slots)
    }

    /// Popcount-style witness: counts allocated thread slots by direct
    /// inspection, independently of the counter.
    // CEP:WHAT: Counts allocated thread slots by direct inspection, independent of the accounting counter.
    // CEP:WHY: The two-source witness discipline (standards 66.1) makes counter drift detectable corruption, not silent failure; the sibling process table exposes the identical witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(capacity); one occupancy test per slot.
    // CEP:EVIDENCE: cargo test -p civ-thread test_accounting_and_error_display.
    pub fn allocated_popcount(&self) -> u64 {
        let mut count = 0;
        for slot in self.slots.iter() {
            if slot.allocated {
                count += 1;
            }
        }
        count
    }

    /// Number of live thread slots.
    // CEP:WHAT: Returns the allocated-thread accounting counter.
    // CEP:WHY: Resource accounting (design.md 3.3 thread accounting) needs the live count without touching table internals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter is maintained by construction and the tests' popcount witness.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_accounting_and_error_display.
    #[inline]
    pub const fn allocated_count(&self) -> u64 {
        self.allocated
    }

    /// Total slot capacity of the backing store.
    // CEP:WHAT: Returns the table's slot capacity.
    // CEP:WHY: Accounting and exhaustion tests need the capacity; deriving it from the backing store keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_table_rejects_invalid_backing.
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.slots.len() as u64
    }

    /// Pops the free-list head; `None` classifies as a full table.
    // CEP:WHAT: Removes and returns the free-list head slot index.
    // CEP:WHY: The intrusive free list makes free-slot choice O(1); one pop primitive keeps spawn on a single shared, provable path, mirroring the process table's design.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TableFull when the list is empty; leaves state unchanged.
    // CEP:ASSUMES: free_head is None exactly when no slot is free; enforced by construction, pop/push pairing, and the test suite's chain-walk witness.
    // CEP:COST: O(1); two loads and two stores.
    // CEP:EVIDENCE: cargo test -p civ-thread test_spawn_validates_arguments, test_reap_closes_tid_and_reuse.
    fn pop_free(&mut self) -> Result<u16, ThreadError> {
        let index = match self.free_head {
            Some(index) => index,
            None => return Err(ThreadError::TableFull),
        };
        self.free_head = self.slots[index as usize].next_free;
        Ok(index)
    }
}
