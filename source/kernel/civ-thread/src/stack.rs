// CEP:FILE: source/kernel/civ-thread/src/stack.rs
// CEP:WHAT: The thread stack metadata model: base, size, and computed top over a fail-closed validation constructor (design.md 3.3 thread stack).
// CEP:WHY: design.md 3.3 names the thread stack as a thread-manager component; validating alignment, page multiplicity, and range representability once at construction makes every ThreadStack value invariant-carrying by type, so thread creation can never record a stack the address space cannot host.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The constructor rejects misaligned bases, zero or non-page-multiple sizes, and unrepresentable base-plus-size ranges with typed errors; no other failure path exists and the type has no failure paths of its own.
// CEP:ASSUMES: The model stores stack metadata only (base, size, top); the stack bytes live in caller-owned memory whose lifetime the caller guarantees. Guard pages, stack growth, and kernel-stack switching are UNDEFINED at this increment (declared in the crate docs); the 16-byte alignment and 4096-byte page are the x86-64 baseline from design.md 1.1.
// CEP:COST: O(1) validation; three checks and one checked add at construction, O(1) field access thereafter.
// CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in source/kernel/civ-thread/tests/thread_resource_tests.rs; Kani harness proof_stack_validation_total in source/kernel/civ-thread/src/proofs.rs.
// CEP:SECURITY: Stack arguments are untrusted (threat model TM-2); a misaligned, empty, or overflowing stack is refused with a typed error before any thread can carry it, and no stack address is ever dereferenced in this model.

//! Thread stack metadata.

use crate::error::ThreadError;

/// Required stack base alignment in bytes (design.md 1.1 x86-64 baseline).
// CEP:WHAT: The stack base alignment constant.
// CEP:WHY: Validation compares against one named alignment instead of a scattered literal (standards Law 7); the value is the ABI alignment of the x86-64 baseline profile.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The target ABI requires 16-byte stack alignment at call boundaries.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in tests/thread_resource_tests.rs.
pub const STACK_ALIGNMENT_BYTES: u64 = 16;

/// Required stack size granularity in bytes (design.md 1.3 page size).
// CEP:WHAT: The stack size page granularity constant.
// CEP:WHY: Whole-page stacks keep the stack allocatable by the physical memory manager and keep size arithmetic frame-exact; one named constant replaces a scattered literal (Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The page size is 4096 bytes per the design.md 1.3 baseline profile.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in tests/thread_resource_tests.rs.
pub const STACK_PAGE_BYTES: u64 = 4096;

/// Thread stack metadata: the base (lowest address), the size in bytes, and
/// the top (base plus size, the highest address of the range).
///
/// A `ThreadStack` value exists only when the constructor accepted the
/// arguments, so the invariants hold by type: the base is 16-byte aligned,
/// the size is a nonzero multiple of the page size, and the top is
/// representable and no smaller than the base.
// CEP:WHAT: The thread stack metadata structure holding base, size, and computed top.
// CEP:WHY: Design.md 3.3 thread stack; storing the computed top keeps the invariant top == base + size checkable in one place instead of recomputing it at every use.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own; the constructor owns all validation.
// CEP:ASSUMES: The stack bytes are caller-owned memory; this type stores metadata only.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args, test_full_lifecycle_walk in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs; Kani harness proof_stack_validation_total.
// CEP:SECURITY: Stack arguments are untrusted; validation is fail-closed and the model dereferences nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ThreadStack {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) base: u64,
    pub(crate) size: u64,
    pub(crate) top: u64,
}

impl ThreadStack {
    /// Validates the stack arguments and computes the top (design.md 3.3
    /// thread stack; fail-closed at creation).
    // CEP:WHAT: Validates a (base, size) pair and constructs the stack metadata, storing top = base + size.
    // CEP:WHY: design.md 3.3 requires the thread stack validated at creation; one constructor makes the invariants a property of the type so spawn and every later reader can rely on them without revalidation (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns StackMisaligned when the base is not STACK_ALIGNMENT_BYTES-aligned, StackSizeInvalid when the size is zero or not a STACK_PAGE_BYTES multiple, StackOverflow when base + size is not representable in u64; no state exists on error.
    // CEP:ASSUMES: The arguments are untrusted raw values (threat model TM-2); no memory at [base, top) is touched by this model.
    // CEP:COST: O(1); two modulo checks, one zero check, one checked add.
    // CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in tests/thread_resource_tests.rs; Kani harness proof_stack_validation_total.
    // CEP:SECURITY: Fail-closed validation; a rejected stack never reaches a thread object.
    pub fn new(base: u64, size: u64) -> Result<Self, ThreadError> {
        if !base.is_multiple_of(STACK_ALIGNMENT_BYTES) {
            return Err(ThreadError::StackMisaligned);
        }
        if size == 0 || !size.is_multiple_of(STACK_PAGE_BYTES) {
            return Err(ThreadError::StackSizeInvalid);
        }
        let top = match base.checked_add(size) {
            Some(top) => top,
            None => return Err(ThreadError::StackOverflow),
        };
        Ok(Self { base, size, top })
    }

    /// The stack base: the lowest address of the stack range.
    // CEP:WHAT: Returns the stack base address.
    // CEP:WHY: The metadata surface of design.md 3.3 thread stack; one accessor per field keeps the private fields the single source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in tests/thread_resource_tests.rs.
    #[inline]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// The stack size in bytes.
    // CEP:WHAT: Returns the stack size in bytes.
    // CEP:WHY: The metadata surface of design.md 3.3 thread stack.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_stack_validation_rejects_bad_args in tests/thread_resource_tests.rs.
    #[inline]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The stack top: base plus size, the highest address of the range.
    // CEP:WHAT: Returns the computed stack top address.
    // CEP:WHY: The top is the stored invariant top == base + size; readers (the scheduler's context switch, later increments) need it without recomputation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_full_lifecycle_walk in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn top(&self) -> u64 {
        self.top
    }
}
