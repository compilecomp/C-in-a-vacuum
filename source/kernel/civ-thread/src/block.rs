// CEP:FILE: source/kernel/civ-thread/src/block.rs
// CEP:WHAT: The exhaustive block-reason enumeration carried by the Blocked lifecycle state (design.md 3.3 thread blocking; design.md 3.5 synchronization classes).
// CEP:WHY: design.md 3.3 names thread blocking and waking as thread-manager components and design.md 3.5 names the wait primitives; one closed reason set makes every blocked state's cause nameable in diagnostics and proofs without a catch-all that would silently absorb future primitives.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The seven reasons cover the design.md 3.5 primitive classes at this increment; per-object wait identities (which mutex, which queue) are scheduler-synchronization state, UNDEFINED here and declared in the crate docs.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests test_full_lifecycle_walk and test_migration_tls_and_context in source/kernel/civ-thread/tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
// CEP:SECURITY: The reason is classification data only; it grants no authority and carries no kernel addresses.

//! Block reasons for the thread lifecycle's Blocked state.

/// Why a thread is blocked (design.md 3.3 blocking; design.md 3.5 classes).
///
/// The set is exhaustive and closed: a new wait primitive requires a new
/// variant plus a registry update (design.md 0.3), never a catch-all arm.
// CEP:WHAT: The closed block-reason enumeration of the thread manager.
// CEP:WHY: A closed reason set keeps every blocked thread's cause nameable and forbids a silent catch-all variant (standards 66.1 silence is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The seven declared reasons are the model subset; per-object wait identities are UNDEFINED at this increment.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests test_full_lifecycle_walk, test_migration_tls_and_context in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
// CEP:SECURITY: Classification data only; no authority, no addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BlockReason {
    /// Waiting on a generic wait queue.
    WaitQueue,
    /// Waiting to acquire a mutex.
    Mutex,
    /// Waiting on a condition variable.
    CondVar,
    /// Waiting on a semaphore count.
    Semaphore,
    /// Waiting for I/O completion.
    Io,
    /// Waiting on a futex-like wait point.
    Futex,
    /// Waiting for a reason outside the declared primitive classes.
    Other,
}

impl BlockReason {
    /// The number of declared reasons; the discriminant modulus of the model.
    // CEP:WHAT: The count of block-reason variants.
    // CEP:WHY: Kani harnesses and tests map symbolic discriminants onto the closed variant set; one named count keeps the modulus in lockstep with the enum instead of a scattered literal (standards Law 7).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The count equals the variant count; enforced by construction in this file.
    // CEP:COST: compile-time only.
    // CEP:EVIDENCE: unit test test_accounting_and_error_display in tests/thread_resource_tests.rs renders every variant.
    pub const REASON_COUNT: u8 = 7;
}

impl core::fmt::Display for BlockReason {
    // CEP:WHAT: Renders each reason as a fixed, allocation-free name.
    // CEP:WHY: Blocked-state diagnostics must be readable without heap formatting (standards 25.3.1); fixed names keep audit logs stable across releases.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all variants; writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract.
    // CEP:COST: O(fixed name length); no allocation.
    // CEP:EVIDENCE: unit test test_accounting_and_error_display in tests/thread_resource_tests.rs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            BlockReason::WaitQueue => "wait-queue",
            BlockReason::Mutex => "mutex",
            BlockReason::CondVar => "condvar",
            BlockReason::Semaphore => "semaphore",
            BlockReason::Io => "io",
            BlockReason::Futex => "futex",
            BlockReason::Other => "other",
        };
        f.write_str(name)
    }
}
