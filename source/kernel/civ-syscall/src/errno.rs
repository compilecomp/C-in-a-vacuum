// CEP:FILE: source/kernel/civ-syscall/src/errno.rs
// CEP:WHAT: The errno ABI table: the stable u32 values every SyscallError variant maps to, the total mapping function, and the block membership test used by tests and proofs to pin the table bounds.
// CEP:WHY: design.md 12.4 requires the system-call ABI to carry versioning and compatibility rules; the errno table is the user-visible stability contract of every dispatch rejection, so it is a documented, collision-free, append-only block of values whose renumbering policy is ticket CEP-148.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: the mapping is total over the closed error set: every variant has exactly one value and no two variants share a value (Kani harness proof_errno_mapping_injective); an out-of-block u32 reports false from is_civ_errno rather than mapping backward.
// CEP:ASSUMES: The errno values are ABI-stable constants in the block [ERRNO_BASE, ERRNO_LIMIT); they are never renumbered, new variants append at the limit and move the limit under the CEP-148 compatibility policy; the errno identifies the error class, not the payload (UnknownNumber of different raw numbers shares one errno by contract).
// CEP:COST: O(1) per mapping: one match returning a constant; no loops, no allocation; is_civ_errno is two comparisons.
// CEP:EVIDENCE: value and injectivity assertions in source/kernel/civ-syscall/tests/syscall_tests.rs; Kani harness proof_errno_mapping_injective over the symbolic variant-pair space.
// CEP:SECURITY: Errno values disclose the rejection class only, never the caller's arguments (design.md CIV-REQ-009); the table is kernel-owned, so a caller cannot influence which value a denial maps to (threat model TM-2).

//! The stable errno ABI table of the syscall dispatch model.

use crate::error::SyscallError;

/// The first value of the CIV errno block.
///
/// The block sits above the classic small errno range so a debugging
/// host that shares a namespace cannot confuse CIV dispatch failures
/// with host errors; the block is `[ERRNO_BASE, ERRNO_LIMIT)`.
// CEP:WHAT: The base constant of the errno ABI block.
// CEP:WHY: One named constant anchors the documented block so every value is derived from it and the table's position is a single documented fact (standards Law 7); moving the block is a CEP-148 ABI change.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is ABI-stable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: block-membership assertions in tests/syscall_tests.rs and proof_errno_mapping_injective.
pub const ERRNO_BASE: u32 = 512;

/// The errno of `SyscallError::UnknownNumber`.
pub const ERRNO_UNKNOWN_NUMBER: u32 = ERRNO_BASE;
/// The errno of `SyscallError::BadArity`.
pub const ERRNO_BAD_ARITY: u32 = ERRNO_BASE + 1;
/// The errno of `SyscallError::BadPointer`.
pub const ERRNO_BAD_POINTER: u32 = ERRNO_BASE + 2;
/// The errno of `SyscallError::NonCanonical`.
pub const ERRNO_NON_CANONICAL: u32 = ERRNO_BASE + 3;
/// The errno of `SyscallError::BadAlignment`.
pub const ERRNO_BAD_ALIGNMENT: u32 = ERRNO_BASE + 4;
/// The errno of `SyscallError::BadLength`.
pub const ERRNO_BAD_LENGTH: u32 = ERRNO_BASE + 5;
/// The errno of `SyscallError::FdInvalid`.
pub const ERRNO_FD_INVALID: u32 = ERRNO_BASE + 6;
/// The errno of `SyscallError::CapabilityMissing`.
pub const ERRNO_CAPABILITY_MISSING: u32 = ERRNO_BASE + 7;
/// The errno of `SyscallError::CapabilityStale`.
pub const ERRNO_CAPABILITY_STALE: u32 = ERRNO_BASE + 8;

/// The number of errno values in the block: one per error variant.
// CEP:WHAT: The errno block size constant.
// CEP:WHY: The block limit is derived from the count, so the table bounds stay in exact agreement with the variant set; appending a variant under CEP-148 grows the count with the entry.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Equal to the variant count of SyscallError.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: membership assertions in proof_errno_mapping_injective.
const ERRNO_COUNT: u32 = 9;

/// One past the last value of the CIV errno block.
// CEP:WHAT: The exclusive limit of the errno ABI block.
// CEP:WHY: is_civ_errno and the proofs need the closed upper bound of the documented table.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Derived from base plus count.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: block-membership assertions in tests/syscall_tests.rs.
pub const ERRNO_LIMIT: u32 = ERRNO_BASE + ERRNO_COUNT;

/// Maps an error to its stable errno value.
///
/// Total over the closed error set and injective on the variant set:
/// distinct variants map to distinct values, and the value never
/// depends on the error's payload. This is the user ABI stability
/// contract; renumbering is a CEP-148 change.
// CEP:ID: CS-d251
// CEP:WHAT: Maps every SyscallError variant to its stable u32 errno value.
// CEP:WHY: design.md 12.4 requires the ABI's error surface to be stable and versioned; one total injective mapping (Kani harness proof_errno_mapping_injective proves distinctness over the symbolic variant-pair space) makes every rejection a fixed wire value instead of a compiler-dependent enum tag the user space could not bind to.
// CEP:STATUS: complete
// CEP:FAILURE: never fails: the function is total over the closed variant set and every arm returns a distinct block constant.
// CEP:ASSUMES: The variant set is closed; the payload of UnknownNumber does not participate in the value (documented ABI contract: the errno identifies the class).
// CEP:COST: O(1); one match returning a constant, no loops, no allocation.
// CEP:EVIDENCE: value assertions in tests/syscall_tests.rs; injectivity and block-membership assertions in proof_errno_mapping_injective.
// CEP:SECURITY: The mapping is a pure function of the kernel-owned variant; a caller cannot steer the value (threat model TM-2).
#[inline]
pub const fn errno_of(error: &SyscallError) -> u32 {
    match error {
        SyscallError::UnknownNumber { nr: _ } => ERRNO_UNKNOWN_NUMBER,
        SyscallError::BadArity => ERRNO_BAD_ARITY,
        SyscallError::BadPointer => ERRNO_BAD_POINTER,
        SyscallError::NonCanonical => ERRNO_NON_CANONICAL,
        SyscallError::BadAlignment => ERRNO_BAD_ALIGNMENT,
        SyscallError::BadLength => ERRNO_BAD_LENGTH,
        SyscallError::FdInvalid => ERRNO_FD_INVALID,
        SyscallError::CapabilityMissing => ERRNO_CAPABILITY_MISSING,
        SyscallError::CapabilityStale => ERRNO_CAPABILITY_STALE,
    }
}

/// True exactly for values inside the CIV errno block.
// CEP:WHAT: Tests a u32 for membership in the documented errno block.
// CEP:WHY: The integration's error channel needs to distinguish CIV errno values from host errno values, and the proofs pin the table bounds through the same predicate; the block bounds are the documented ABI fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all u32 and returns false for out-of-block values instead of an error.
// CEP:ASSUMES: The block is half-open [ERRNO_BASE, ERRNO_LIMIT).
// CEP:COST: O(1); two comparisons.
// CEP:EVIDENCE: membership assertions in tests/syscall_tests.rs and proof_errno_mapping_injective.
#[inline]
pub const fn is_civ_errno(value: u32) -> bool {
    value >= ERRNO_BASE && value < ERRNO_LIMIT
}
