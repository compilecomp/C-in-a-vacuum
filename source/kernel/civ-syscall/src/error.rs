// CEP:FILE: source/kernel/civ-syscall/src/error.rs
// CEP:WHAT: The closed error taxonomy of the syscall dispatch model: the unknown-number arm, the argument-validation arms (arity, pointer window, alignment, length and count bounds, descriptor bounds), and the capability-gate arms (missing, stale).
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; design.md 12.4 makes the syscall ABI the contract every user request passes and 9.1 makes capability validation a required protection, so one total error enum makes every dispatch rejection nameable at call sites, in the errno table, and in proofs instead of a panic or a silent fallthrough.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: The variant set is closed (new failure modes require a new variant plus a registry update per the design.md 0.3 completeness rule) and is exactly the set the errno table in errno.rs maps.
// CEP:COST: O(1) construction; Display is O(message length), longest message 60 bytes (BadLength); no allocation.
// CEP:EVIDENCE: every arm is asserted across source/kernel/civ-syscall/tests/syscall_tests.rs (one assertion per arm across the adversarial matrix) and mapped in the errno injectivity harness proof_errno_mapping_injective.
// CEP:SECURITY: Error variants disclose no caller state beyond the classification itself (design.md CIV-REQ-009); messages are fixed strings, so an adversary learns only that a boundary rejected the request (threat model TM-2, TM-3).

//! Failure modes of the syscall dispatch model.

use core::fmt;

/// Every failure the syscall dispatch model can report.
///
/// No variant indicates a panic path; all are returned values. The set
/// is closed and mirrors the pipeline stages: the number registry
/// mints `UnknownNumber`, the argument validators mint the validation
/// arms, and the capability gate mints the capability arms.
// CEP:WHAT: The closed error taxonomy of the syscall dispatch model.
// CEP:WHY: One total error enum makes every dispatch rejection nameable at call sites and in the errno ABI (errno.rs maps this set), satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: The variant set is total over the declared failure modes of the dispatch pipeline.
// CEP:COST: O(1) construction; Display is O(longest message 60 bytes); no allocation.
// CEP:EVIDENCE: per-arm assertions across tests/syscall_tests.rs; errno mapping in proof_errno_mapping_injective.
// CEP:SECURITY: Variants disclose only the rejection class, never caller state (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SyscallError {
    /// The number is outside the closed registry; the payload is the
    /// raw rejected number.
    UnknownNumber {
        /// The raw syscall number that failed classification.
        nr: u64,
    },
    /// The argument word count differs from the operation's wire arity.
    BadArity,
    /// A pointer argument names a kernel-half address.
    BadPointer,
    /// A pointer argument lies in the canonical hole between the user
    /// window and the kernel half.
    NonCanonical,
    /// A pointer argument violates the operation's alignment
    /// requirement.
    BadAlignment,
    /// A length or count is zero, exceeds its operation bound, is not
    /// page-multiple where required, or makes the (pointer, length)
    /// range wrap or leave the user window.
    BadLength,
    /// A descriptor argument exceeds the descriptor value bound or is
    /// rejected by the caller-supplied descriptor validity delegate.
    FdInvalid,
    /// The presented capability token is the null token, names a slot
    /// outside the caller's capability view, or names a slot of the
    /// wrong capability class (threat model TM-3: forgery).
    CapabilityMissing,
    /// The token names the right slot and class but a generation that
    /// is not the slot's live generation (threat model TM-3: stale or
    /// forged handle).
    CapabilityStale,
}

impl fmt::Display for SyscallError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable dispatch failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic and disclose nothing beyond the classification (design.md CIV-REQ-009).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 44 bytes; no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_errno_mapping_stable_and_distinct (tests/syscall_tests.rs).
    // CEP:SECURITY: Fixed strings only; no caller data is interpolated.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            SyscallError::UnknownNumber { nr: _ } => "syscall number outside the registry",
            SyscallError::BadArity => "argument word count differs from the arity",
            SyscallError::BadPointer => "pointer names a kernel-half address",
            SyscallError::NonCanonical => "pointer is non-canonical",
            SyscallError::BadAlignment => "argument violates the alignment requirement",
            SyscallError::BadLength => {
                "length or count is zero, unaligned to pages, or out of range"
            }
            SyscallError::FdInvalid => "descriptor value is invalid",
            SyscallError::CapabilityMissing => "required capability not presented",
            SyscallError::CapabilityStale => "capability generation is stale",
        };
        f.write_str(message)
    }
}

impl core::error::Error for SyscallError {}
