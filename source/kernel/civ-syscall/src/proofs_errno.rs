// CEP:FILE: source/kernel/civ-syscall/src/proofs_errno.rs
// CEP:WHAT: The errno Kani harness: injectivity, block membership, and table equality over the symbolic selector-pair space of distinct error variants.
// CEP:WHY: design.md 12.4 (application interfaces: all APIs require versioning and compatibility rules) makes the errno table the user ABI stability contract of every dispatch rejection, and standards 54.1 requires the injectivity claim to be discharged symbolically over the variant-pair space.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: The error space is the nine-variant selector space (the UnknownNumber payload is symbolic and shares one errno by the documented class-identity contract); pairs with equal selectors are excluded by assumption.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_errno_mapping_injective; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The mapping is kernel-owned; the harness pins that a caller cannot observe a drifting or colliding table (threat model TM-2).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-syscall --harness proof_errno_mapping_injective
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped mapping over the full selector-pair space of distinct variants; the payload-independence contract (one errno per class) is documented in errno.rs and asserted through the symbolic UnknownNumber payload.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the errno ABI mapping.

use crate::errno::{
    errno_of, is_civ_errno, ERRNO_BAD_ALIGNMENT, ERRNO_BAD_ARITY, ERRNO_BAD_LENGTH,
    ERRNO_BAD_POINTER, ERRNO_CAPABILITY_MISSING, ERRNO_CAPABILITY_STALE, ERRNO_FD_INVALID,
    ERRNO_NON_CANONICAL, ERRNO_UNKNOWN_NUMBER,
};
use crate::error::SyscallError;

// The error selector bound: the nine SyscallError variants.
const ERROR_VARIANT_COUNT: u8 = 9;

/// Builds one error variant from a selector.
// CEP:WHAT: The error selector helper of the errno harness.
// CEP:WHY: Symbolic errors are built from a selector over the nine variants so the variant-pair space is the bounded model of the error set.
// CEP:STATUS: complete
// CEP:FAILURE: returns BadArity for selectors at or above the variant count (unreachable under the harness assumption).
// CEP:ASSUMES: The caller assumed the selector is below ERROR_VARIANT_COUNT.
// CEP:COST: O(1); one match.
// CEP:EVIDENCE: proof_errno_mapping_injective.
fn symbolic_error(selector: u8, nr: u64) -> SyscallError {
    match selector {
        0 => SyscallError::UnknownNumber { nr },
        1 => SyscallError::BadArity,
        2 => SyscallError::BadPointer,
        3 => SyscallError::NonCanonical,
        4 => SyscallError::BadAlignment,
        5 => SyscallError::BadLength,
        6 => SyscallError::FdInvalid,
        7 => SyscallError::CapabilityMissing,
        8 => SyscallError::CapabilityStale,
        _ => SyscallError::BadArity,
    }
}

/// The documented errno of the variant a selector names.
// CEP:WHAT: The errno reference table of the errno harness.
// CEP:WHY: The harness pins the mapping to the exact documented constants, not merely to distinctness, so a renumbered table fails the property.
// CEP:STATUS: complete
// CEP:FAILURE: returns ERRNO_BAD_ARITY for selectors at or above the variant count (unreachable under the harness assumption).
// CEP:ASSUMES: The caller assumed the selector is below ERROR_VARIANT_COUNT.
// CEP:COST: O(1); one match.
// CEP:EVIDENCE: proof_errno_mapping_injective.
fn expected_errno(selector: u8) -> u32 {
    match selector {
        0 => ERRNO_UNKNOWN_NUMBER,
        1 => ERRNO_BAD_ARITY,
        2 => ERRNO_BAD_POINTER,
        3 => ERRNO_NON_CANONICAL,
        4 => ERRNO_BAD_ALIGNMENT,
        5 => ERRNO_BAD_LENGTH,
        6 => ERRNO_FD_INVALID,
        7 => ERRNO_CAPABILITY_MISSING,
        8 => ERRNO_CAPABILITY_STALE,
        _ => ERRNO_BAD_ARITY,
    }
}

/// Harness: errno injectivity. Over the symbolic selector-pair space
/// of distinct error variants (with fully symbolic payloads): the two
/// mapped errno values differ, both lie inside the documented block,
/// and each equals the exact documented constant of its variant; the
/// mapping is total and nothing panics.
// CEP:ID: CS-e34
// CEP:WHAT: Proves the errno mapping is injective on the variant set, block-bounded, and equal to the documented table.
// CEP:WHY: Discharges the design.md 12.4 ABI-stability obligation: no two distinct error classes share a wire value, no value escapes the documented block, and the table cannot silently drift from its constants.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bounds: the error space is the nine-variant selector space (the UnknownNumber payload is symbolic and shares one errno by the documented class-identity contract); pairs with equal selectors are excluded by assumption.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_errno_mapping_injective; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_errno_mapping_injective() {
    let sel_a: u8 = kani::any();
    let sel_b: u8 = kani::any();
    kani::assume(sel_a < ERROR_VARIANT_COUNT);
    kani::assume(sel_b < ERROR_VARIANT_COUNT);
    kani::assume(sel_a != sel_b);
    let nr_a: u64 = kani::any();
    let nr_b: u64 = kani::any();
    let err_a = symbolic_error(sel_a, nr_a);
    let err_b = symbolic_error(sel_b, nr_b);
    let code_a = errno_of(&err_a);
    let code_b = errno_of(&err_b);
    assert_ne!(code_a, code_b, "two distinct variants share an errno");
    assert!(
        is_civ_errno(code_a) && is_civ_errno(code_b),
        "errno outside the documented block"
    );
    assert_eq!(code_a, expected_errno(sel_a), "errno table drifted");
    assert_eq!(code_b, expected_errno(sel_b), "errno table drifted");
}
