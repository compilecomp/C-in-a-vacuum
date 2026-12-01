// CEP:FILE: source/kernel/civ-thread/src/accounting.rs
// CEP:WHAT: The thread accounting surface of the thread table: checked cpu-token consumption and the block/wake/cpu read witness (design.md 3.3 thread accounting).
// CEP:WHY: design.md 3.3 names thread accounting as a thread-manager component; consumption uses checked arithmetic so a token overflow is a typed failure instead of a wrapped counter, and charging is legal only while the thread is Running because a blocked or runnable thread consumes no CPU in this model.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: charge_cpu_tokens returns IllegalTransition when the thread is not Running and AccountingOverflow when the checked addition exceeds u64; failed charges leave the counter unchanged.
// CEP:ASSUMES: cpu_tokens are unstructured scheduler accounting units (the scheduler increment, design.md 3.4, defines their conversion to time); block_count and wake_count are saturating counters whose saturation bound u64::MAX is documented and unreachable in any table lifetime.
// CEP:COST: O(1) per operation; one checked add per charge.
// CEP:EVIDENCE: unit test test_accounting_and_error_display, test_full_lifecycle_walk in source/kernel/civ-thread/tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
// CEP:SECURITY: Accounting data is integrity-relevant (design.md 16.1 performance instrumentation); every operation passes the fail-closed identifier resolution and overflow is typed, never wrapped.

//! Thread accounting: cpu-token charging and counters.

use crate::error::ThreadError;
use crate::id::ThreadId;
use crate::state::ThreadState;
use crate::table::ThreadTable;

impl ThreadTable<'_> {
    /// Charges consumed cpu tokens to the resolved running thread with
    /// checked addition.
    // CEP:WHAT: Resolves a thread identifier, requires the Running state, and adds the consumed tokens with checked arithmetic.
    // CEP:WHY: design.md 3.3 thread accounting; the checked add makes counter exhaustion a typed failure (Law 6 no unbounded failure; standards 66.4 wrapping is a defect), and the Running requirement keeps the model honest: a thread consumes CPU only while it executes.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is not Running, AccountingOverflow when cpu_tokens + tokens exceeds u64; the counter is unchanged on every error path.
    // CEP:ASSUMES: Tokens are unstructured accounting units; the charge models a post-execution accounting event on the still-running thread.
    // CEP:COST: O(1); resolution, one state check, one checked add.
    // CEP:EVIDENCE: cargo test -p civ-thread test_accounting_and_error_display.
    // CEP:SECURITY: A forged identifier cannot charge another thread's budget (fail-closed resolution).
    pub fn charge_cpu_tokens(&mut self, tid: ThreadId, tokens: u64) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state != ThreadState::Running {
            return Err(ThreadError::IllegalTransition);
        }
        let total = match self.slots[index].cpu_tokens.checked_add(tokens) {
            Some(total) => total,
            None => return Err(ThreadError::AccountingOverflow),
        };
        self.slots[index].cpu_tokens = total;
        Ok(())
    }

    /// The accounting witness: (cpu_tokens, block_count, wake_count) of the
    /// resolved thread.
    // CEP:WHAT: Resolves a thread identifier and returns its three accounting counters.
    // CEP:WHY: design.md 3.3 thread accounting and design.md 16.1 instrumentation need one read witness; the read passes the fail-closed identifier resolution so counters cannot be probed for dead or forged threads.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers.
    // CEP:ASSUMES: block_count and wake_count are saturating counters (see the file header).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_accounting_and_error_display, test_full_lifecycle_walk.
    pub fn accounting(&self, tid: ThreadId) -> Result<(u64, u64, u64), ThreadError> {
        let index = self.resolve(tid)?;
        let slot = self.slots[index];
        Ok((slot.cpu_tokens, slot.block_count, slot.wake_count))
    }
}
