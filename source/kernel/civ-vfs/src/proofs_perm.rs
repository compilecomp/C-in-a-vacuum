// CEP:FILE: source/kernel/civ-vfs/src/proofs_perm.rs
// CEP:WHAT: The Kani bounded model-checking harness for the permission gate: the deny-by-default grant iff-condition over the full symbolic mode, class, kind, and capability space, checked against the independent reference predicate.
// CEP:WHY: design.md 6.4 file permissions and 9.1 capability validation with CIV-REQ-003 and CIV-REQ-009 make the default-deny decision a mechanical obligation (standards 54.1 FV prime law); the harness discharges it against the shipped gate over the whole modeled input space, modeling the TM-2 permission forger.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. The harness is excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Declared model bounds: the whole u16 mode space and u8 capability space (the masks drop only bits the shifts cannot see), class and kind masked to their discriminant ranges.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_permission_default_deny; the log lands in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary directly: TM-2 arbitrary mode bits and capability sets presented by the caller.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vfs --harness proof_permission_default_deny
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source (no abstract model) over the full raw mode and capability widths; the composite open gate's mount-flag arms (ReadOnlyMount, NoExecMount) are pure bit tests pinned by the adversarial unit matrix in tests/vfs_table_tests.rs instead of symbolically. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the permission gate.
//!
//! The harness runs against the same source the kernel ships and
//! compares against the independent oracle in `proofs_reference.rs`;
//! bounds are declared per harness and registered in
//! verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::VfsError;
use crate::perm::{check_access, AccessKind, CapabilitySet, ModeBits, PrincipalClass};
use crate::proofs_reference::reference_grant;

/// The class discriminant ceiling (owner, group, other).
// CEP:WHAT: The class discriminant ceiling constant.
// CEP:WHY: The symbolic class selector is masked to the three discriminants; the ceiling is the named bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Values above the ceiling are unreachable after the assume.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_permission_default_deny.
pub(crate) const PROOF_CLASS_LAST: u8 = 2;

/// The kind discriminant ceiling (read, write, execute).
// CEP:WHAT: The kind discriminant ceiling constant.
// CEP:WHY: The symbolic kind selector is masked to the three discriminants; the ceiling is the named bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Values above the ceiling are unreachable after the assume.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_permission_default_deny.
pub(crate) const PROOF_KIND_LAST: u8 = 2;

/// Harness: the permission gate is deny-by-default with the exact
/// iff-condition.
///
/// Fully symbolic mode bits and capability bits over their whole raw
/// widths, with the principal class and access kind masked to their
/// discriminants: the gate grants exactly when the class triple holds
/// the kind bit and the capability set holds the required class bit
/// (the independent reference recomputes the condition from the
/// documented layout), every denial is PermissionDenied or
/// CapabilityMissing, and no input combination panics.
// CEP:ID: CS-e24
// CEP:WHAT: Proves the mode-and-capability grant iff-condition over the full symbolic mode, class, kind, and capability space.
// CEP:WHY: Discharges the default-deny contract (design.md 6.4 file permissions, 9.1 capability validation; CIV-REQ-003, CIV-REQ-009) against untrusted permission requests (TM-2): nothing presented can grant access the bits deny.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: the whole u16 mode space and u8 capability space (the masks drop only bits the shifts cannot see), class and kind masked to their discriminant ranges.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_permission_default_deny; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_permission_default_deny() {
    let raw_mode: u16 = kani::any();
    let raw_caps: u8 = kani::any();
    let class_bits: u8 = kani::any();
    kani::assume(class_bits <= PROOF_CLASS_LAST);
    let kind_bits: u8 = kani::any();
    kani::assume(kind_bits <= PROOF_KIND_LAST);
    let class = match class_bits {
        0 => PrincipalClass::Owner,
        1 => PrincipalClass::Group,
        _ => PrincipalClass::Other,
    };
    let kind = match kind_bits {
        0 => AccessKind::Read,
        1 => AccessKind::Write,
        _ => AccessKind::Execute,
    };
    let verdict = check_access(
        ModeBits::from_raw(raw_mode),
        class,
        kind,
        CapabilitySet::from_bits(raw_caps),
    );
    assert_eq!(
        verdict.is_ok(),
        reference_grant(raw_mode, class, kind, raw_caps),
        "grant decision violates the deny-by-default iff-condition"
    );
    if let Err(error) = verdict {
        assert!(
            matches!(
                error,
                VfsError::PermissionDenied | VfsError::CapabilityMissing
            ),
            "permission gate returned an error outside the declared set"
        );
    }
}
