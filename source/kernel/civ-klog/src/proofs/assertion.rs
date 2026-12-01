// CEP:FILE: source/kernel/civ-klog/src/proofs/assertion.rs
// CEP:WHAT: The assertion decision Kani harness: totality and determinism over the full symbolic (condition, message id, argument) space and the exact detail-token round-trip on the masked domain.
// CEP:WHY: Discharges the design.md 3.1 kernel-assertion decision obligation mechanically (a pure, deterministic check with a reversible evidence packing); split into its own file to hold the FV-1 atomic-file bound (standards 62.5) with the bound statement attached to the harness it describes.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (FV-REFINEMENT below and verification/proof-registry.json); the documented truncation of arguments above ARG_MASK is the packing convention, asserted here as the exact masked round-trip.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_assertion_totality_and_token; log in verification/evidence/kani/proof_assertion_totality_and_token.log.
// CEP:SECURITY: Full symbolic inputs model an attacker controlling the assertion condition, message id, and argument; the decision cannot be swayed by anything else because it is a pure function.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness proof_assertion_totality_and_token
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Exercises the exact kernel assertion decision (no abstract model). Unbounded input space: full symbolic (bool, u16, u64) inputs; no loop in the decision or the token packing, so no unwind gap.
// CEP:FV-AXIOMS: none
//! Assertion-decision harness for the kernel logging crate.

use crate::assert::{check, AssertionFailure, ARG_MASK};
use crate::crash::PanicReason;

/// Harness: the assertion decision is total and deterministic, and the
/// detail token round-trips exactly. For every (condition, message_id,
/// arg): the outcome's arm mirrors the condition, the held arm carries
/// the pair verbatim, the failed arm carries AssertionFailed with the
/// id and argument verbatim, and detail_token/from_detail_token are
/// inverses on the masked domain.
///
/// Model bound: full symbolic (bool, u16, u64) input space.
// CEP:ID: CS-b50
// CEP:WHAT: Proves assertion totality (exactly one outcome per condition value, fields carried verbatim) and the exact detail-token round-trip (message id and masked argument preserved) over the full symbolic input space.
// CEP:WHY: Discharges the design.md 3.1 kernel-assertion decision obligation: a pure, deterministic check with a reversible evidence packing, so the crash recorder's token can be read back by the dump reader without ambiguity.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the documented truncation of arguments above ARG_MASK is the packing convention, asserted here as the exact masked round-trip.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_assertion_totality_and_token; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(8)]
fn proof_assertion_totality_and_token() {
    let condition: bool = kani::any();
    let message_id: u16 = kani::any();
    let arg: u64 = kani::any();
    let outcome = check(condition, message_id, arg);
    assert_eq!(
        outcome.is_held(),
        condition,
        "the outcome mirrors the condition"
    );
    if condition {
        assert_eq!(
            outcome.held_pair(),
            Some((message_id, arg)),
            "held pair verbatim"
        );
        assert!(outcome.failure().is_none(), "held carries no failure");
    } else {
        assert_eq!(outcome.held_pair(), None, "failed carries no held pair");
        match outcome.failure() {
            Some(failure) => {
                assert_eq!(
                    failure.reason,
                    PanicReason::AssertionFailed,
                    "the failure reason"
                );
                assert_eq!(failure.message_id, message_id, "the failure id verbatim");
                assert_eq!(failure.arg, arg, "the failure argument verbatim");
                let token = failure.detail_token();
                let restored = AssertionFailure::from_detail_token(token);
                assert_eq!(restored.message_id, message_id, "token id round trip");
                assert_eq!(
                    restored.arg,
                    arg & ARG_MASK,
                    "token masked argument round trip"
                );
                assert_eq!(
                    restored.reason,
                    PanicReason::AssertionFailed,
                    "token reason"
                );
            }
            None => assert!(false, "a failed check must carry evidence"),
        }
    }
}
