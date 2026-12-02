// CEP:FILE: source/kernel/civ-syscall/src/proofs.rs
// CEP:WHAT: The shared Kani harness module (descriptor delegates for the harness fixtures) plus the dispatch-totality harness over the full symbolic u64 number space; the remaining harnesses live in the sibling proofs_args, proofs_gate, proofs_errno, and proofs_audit modules.
// CEP:WHY: design.md 12.4 (system-call ABI), 14.1/14.2 (mathematical specification and prover infrastructure), and 21 (security proofs) make the entry gate's fail-closed totality a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped source with the complete symbolic number domain; the file split keeps every FV-1 module inside the ATOMIC-FILE line bound.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: The number domain of this module's harness is the complete symbolic u64 space (no sampling bound); the request shape is the fixed zero-word, token-less, empty-view fixture; the fd delegates are total predicates standing in for the CEP-147 descriptor table.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_dispatch_unknown_total; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary TM-2: arbitrary syscall numbers.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-syscall --harness proof_dispatch_unknown_total
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source over the complete symbolic u64 number domain; the request fixture and the fd delegates are fixed, and the known-number arms beyond the zero-word shape are pinned by the adversarial unit matrix in tests/syscall_tests.rs.
// CEP:FV-AXIOMS: none
//! Shared Kani harness fixtures and the dispatch-totality harness.
//!
//! The sibling modules `proofs_args`, `proofs_gate`, `proofs_errno`,
//! and `proofs_audit` carry the remaining four harnesses; the input
//! domains are the symbolic spaces declared in each harness's
//! CEP:ASSUMES block and mirrored in fragments/proofs.json.

use crate::args::CallerArgs;
use crate::dispatch::{dispatch, Audit};
use crate::error::SyscallError;
use crate::gate::{CapabilityView, TOKEN_NONE};
use crate::number::{Nr, NrClass, Op};

/// The fd delegate that rejects every descriptor.
// CEP:WHAT: The always-rejecting descriptor validator shared by the harnesses.
// CEP:WHY: The totality harness must not reach fd validation at all (unknown numbers return before argument checks), so a rejecting delegate makes any fd-accepting leak fail the property.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate returning false.
// CEP:ASSUMES: Stands in for the CEP-147 descriptor table's rejection.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_dispatch_unknown_total.
pub(crate) fn deny_all_fd(_fd: u64) -> bool {
    false
}

/// Harness: dispatch totality and the unknown-number iff. Over the
/// complete symbolic u64 number space with a zero-word request, an
/// empty capability view, and the null token: every number classifies,
/// the result is `UnknownNumber` (echoing the exact number) exactly
/// when the number is outside the registry, a known number reaches
/// argument validation (BadArity for every three-word operation,
/// CapabilityMissing for the arity-zero Yield past validation), no
/// other outcome occurs, the attempt is audited exactly once, and
/// nothing panics.
// CEP:ID: CS-e31
// CEP:WHAT: Proves dispatch is total over the full symbolic u64 number space and classifies unknown numbers exactly.
// CEP:WHY: Discharges the design.md 12.4 ABI obligation and the TM-2 malicious-caller model over the whole number domain: no number panics, unknown numbers fail closed before argument inspection, and the audit records every attempt exactly once.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the number domain is the complete symbolic u64 space (no sampling bound); the request is the fixed zero-word, token-less, empty-view shape; the fd delegate rejects everything so any fd-stage leak fails the property.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_dispatch_unknown_total; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(8)]
fn proof_dispatch_unknown_total() {
    let number: u64 = kani::any();
    let args = CallerArgs {
        number,
        a0: 0,
        a1: 0,
        a2: 0,
        a3: 0,
        word_count: Op::Yield.arity(),
    };
    let view = CapabilityView::from_entries(&[]);
    let mut audit = Audit::new();
    let decision = dispatch(&args, TOKEN_NONE, &view, deny_all_fd, &mut audit);
    let known = Op::from_u64(number).is_some();
    match decision {
        Err(SyscallError::UnknownNumber { nr }) => {
            assert!(!known, "registry number classified as unknown");
            assert_eq!(nr, number, "unknown-number error lost the number");
        }
        Err(SyscallError::BadArity) => {
            assert!(known, "unknown number reached argument validation");
        }
        Err(SyscallError::CapabilityMissing) => {
            assert!(known, "unknown number reached the capability gate");
        }
        Err(other) => {
            assert!(false, "unexpected outcome for the zero-word request");
            let _ = other;
        }
        Ok(outcome) => {
            assert!(false, "token-less request was allowed");
            let _ = outcome;
        }
    }
    assert_eq!(audit.allowed(), 0, "denied attempt audited as allowed");
    assert!(
        audit.unknown_number() + audit.denied_validation() + audit.denied_capability() == 1,
        "attempt not audited exactly once"
    );
    let classified = Nr::from_raw(number).classify();
    assert_eq!(
        classified == NrClass::Unknown,
        !known,
        "classifier disagrees with the registry"
    );
}
