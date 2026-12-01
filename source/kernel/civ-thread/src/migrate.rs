// CEP:FILE: source/kernel/civ-thread/src/migrate.rs
// CEP:WHAT: The thread migration surface of the thread table: affinity mask validation and the set/get operations (design.md 3.3 thread migration).
// CEP:WHY: design.md 3.3 names thread migration as a thread-manager component; changing a thread's CPU set is a validated, identifier-checked mutation so a forged identifier cannot steer another thread to attacker-chosen CPUs and a zero mask (a thread with no legal CPU) is refused instead of silently stranding the thread.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: set_affinity returns InvalidArgument for a zero mask, IllegalTransition when the resolved thread is terminal (Exited or Reaped), and the identifier's typed failure classification otherwise; failed operations leave the mask unchanged.
// CEP:ASSUMES: The affinity mask is a u64 bitmap over CPU numbers zero through sixty-three (the x86-64 baseline's 64-CPU ceiling, design.md 1.1); the scheduler's enforcement of the mask at dispatch (design.md 3.4) is UNDEFINED at this increment and declared in the crate docs; NUMA topology and load-balancing interaction are UNDEFINED.
// CEP:COST: O(1) per operation; one validation, one field write.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in source/kernel/civ-thread/tests/thread_resource_tests.rs.
// CEP:SECURITY: The mask is scheduling authority over the thread; every change passes the fail-closed identifier resolution, and a zero mask is refused (standards 66.1 silence is a defect).

//! Thread migration: affinity mask management.

use crate::error::ThreadError;
use crate::id::ThreadId;
use crate::table::ThreadTable;

/// The highest CPU number addressable by the u64 affinity mask.
// CEP:WHAT: The affinity mask's CPU-number ceiling constant.
// CEP:WHY: The u64 mask addresses exactly 64 CPUs; one named ceiling derived from the mask width keeps the mask's domain explicit instead of implied by the type width (standards Law 2).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Tied to the u64 mask type; the design.md 1.1 baseline platform has at most 64 CPUs.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
pub const MAX_CPU_NUMBER: u32 = u64::BITS - 1;

impl ThreadTable<'_> {
    /// Migrates the resolved thread to a new affinity mask; the mask must be
    /// nonzero and the thread must not be terminal.
    // CEP:WHAT: Resolves a thread identifier, validates the mask, and changes the thread's CPU affinity.
    // CEP:WHY: design.md 3.3 thread migration; validation precedes the write so a failed migration leaves the thread's current mask intact (transactionality) and a dead thread can never be migrated.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, InvalidArgument for a zero mask, IllegalTransition when the thread is terminal; the mask is unchanged on every error path.
    // CEP:ASSUMES: The mask's domain is CPU numbers zero through MAX_CPU_NUMBER; scheduler-side enforcement is UNDEFINED at this increment.
    // CEP:COST: O(1); resolution, two checks, one field write.
    // CEP:EVIDENCE: cargo test -p civ-thread test_migration_tls_and_context.
    // CEP:SECURITY: Migration is scheduling authority; a zero mask or a dead target is refused with a typed error.
    pub fn set_affinity(&mut self, tid: ThreadId, mask: u64) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if mask == 0 {
            return Err(ThreadError::InvalidArgument);
        }
        if self.slots[index].state.is_terminal() {
            return Err(ThreadError::IllegalTransition);
        }
        self.slots[index].affinity = mask;
        Ok(())
    }

    /// The affinity mask of the resolved thread.
    // CEP:WHAT: Resolves a thread identifier and returns that thread's affinity mask.
    // CEP:WHY: Migration callers and diagnostics need the current mask; the read passes the fail-closed identifier resolution.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers; the mask of an allocated, not-yet-destroyed thread is always nonzero by the spawn and destroy contracts.
    // CEP:ASSUMES: none beyond resolve.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread test_migration_tls_and_context.
    pub fn affinity(&self, tid: ThreadId) -> Result<u64, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].affinity)
    }
}
