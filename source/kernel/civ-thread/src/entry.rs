// CEP:FILE: source/kernel/civ-thread/src/entry.rs
// CEP:WHAT: The thread object model: one slot over caller-provided backing holding lifecycle state, owning process, stack metadata, the saved register-context record (validity generation plus register image), bounded thread-local storage, affinity mask, generation, accounting counters, free-list link, and occupancy (design.md 3.3 thread object).
// CEP:WHY: design.md 3.3 names the thread object as the thread-manager component that every other component (identifier allocator, stack, context, TLS, migration, accounting) decorates; a plain-data slot keeps the storage inspectable and Copy-safe while private fields let lifecycle, generation, and accounting change only through the checked table operations.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Generation, free-list, and occupancy semantics are enforced exclusively by ThreadTable (enforced by private fields); the stack field is Option so a destroyed thread object holds no stack; the saved register-context record's generational discipline is enforced by the table's context operations; accounting counters are maintained by the table's checked and saturating operations.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests across source/kernel/civ-thread/tests/thread_lifecycle_tests.rs, tests/thread_resource_tests.rs, and tests/thread_context_tests.rs (the state witness compares complete entries); Kani harnesses over table state in source/kernel/civ-thread/src/proofs.rs and src/proofs/context.rs.
// CEP:SECURITY: Slot contents are the stored authority boundary; private fields prevent forgery of state, generation, context, or accounting outside the table.

//! Thread table entry: the thread object model.

use crate::context::RegisterContext;
use crate::stack::ThreadStack;
use crate::state::ThreadState;
use crate::tls::TlsStore;

/// One thread slot: the thread object of design.md 3.3.
// CEP:WHAT: The thread object structure held in one table slot.
// CEP:WHY: Design.md 3.3 thread object; concentrating the object's fields in one Copy type keeps the CEP-SMT-01 transactionality witness a byte-identical comparison and keeps every field's mutation behind the table.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Field invariants (stack present while allocated and not destroyed, affinity nonzero while allocated, saved-context generational validity per the context model) are enforced by ThreadTable operations.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: the state witness comparisons in tests/thread_lifecycle_tests.rs, tests/thread_resource_tests.rs, and tests/thread_context_tests.rs; Kani harnesses in src/proofs.rs and src/proofs/context.rs.
// CEP:SECURITY: Private fields prevent forgery of state, generation, context, or accounting outside the table.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ThreadEntry {
    // Crate-visible for the CEP-SMT-01 transactionality state witness and
    // the Kani harnesses.
    pub(crate) state: ThreadState,
    pub(crate) owner: u64,
    pub(crate) stack: Option<ThreadStack>,
    pub(crate) context: RegisterContext,
    pub(crate) tls: TlsStore,
    pub(crate) affinity: u64,
    pub(crate) generation: u64,
    pub(crate) cpu_tokens: u64,
    pub(crate) block_count: u64,
    pub(crate) wake_count: u64,
    pub(crate) next_free: Option<u16>,
    pub(crate) allocated: bool,
}

impl ThreadEntry {
    /// The uninitialized slot value: unallocated, terminal tombstone state,
    /// no resources, generation zero.
    // CEP:WHAT: Constructs the empty, unallocated thread slot value.
    // CEP:WHY: Caller-provided backing memory must never surface as a live thread; a single named empty value makes the initialization contract mechanical, and the Reaped tombstone keeps the state valid for the reaper's free path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Generation semantics (advance on reap, start at zero) are enforced exclusively by ThreadTable.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: unit test test_table_rejects_invalid_backing, test_full_lifecycle_walk in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            state: ThreadState::Reaped,
            owner: 0,
            stack: None,
            context: RegisterContext::none(),
            tls: TlsStore::empty(),
            affinity: 0,
            generation: 0,
            cpu_tokens: 0,
            block_count: 0,
            wake_count: 0,
            next_free: None,
            allocated: false,
        }
    }
}
