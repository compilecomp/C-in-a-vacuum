// CEP:FILE: source/kernel/civ-syscall/src/proofs_args.rs
// CEP:WHAT: The pointer/length Kani harness: exact classification of bounded symbolic (pointer, length) pairs built from small offsets around the five address-space boundary anchors plus near-maximum lengths for the wrap arm.
// CEP:WHY: design.md 12.4 (system-call ABI) and 4.4 (user memory interfaces) make the buffer-range validation the fail-closed boundary over untrusted argument words (threat model TM-2), and standards 54.1 requires the exact iff to be discharged symbolically rather than sampled.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Pointers are offsets of at most PROBE_OFFSET_MAX from the five boundary anchors; lengths are at most PROBE_OFFSET_MAX or at least u64::MAX minus PROBE_OFFSET_MAX (the wrap arm); the alignment is the shipped BUF_ALIGNMENT; the deeper interior window is pinned by the adversarial unit matrix in tests/syscall_tests.rs.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_pointer_length_validation_exact; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary TM-2: arbitrary pointers and lengths, including kernel-half and non-canonical values.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-syscall --harness proof_pointer_length_validation_exact
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped validator over the declared probe window around the address-space boundaries; interior windows away from every boundary accept by the same conjunction and are unit-pinned.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the pointer/length argument validator.

use crate::args::{validate_ptr_len, BUF_ALIGNMENT, KERNEL_BASE, USER_TOP};
use crate::error::SyscallError;

// The probe window: symbolic offsets at or below this span around each
// boundary anchor.
const PROBE_OFFSET_MAX: u64 = 16;
// The boundary anchors: user bottom, user top from inside, the
// canonical hole, the kernel base, and the u64 maximum.
const PROBE_ANCHOR_COUNT: usize = 5;
const PROBE_ANCHORS: [u64; PROBE_ANCHOR_COUNT] = [
    0,
    USER_TOP - PROBE_OFFSET_MAX,
    USER_TOP,
    KERNEL_BASE,
    u64::MAX - PROBE_OFFSET_MAX,
];

/// Harness: exact pointer/length classification. Over symbolic
/// (pointer, length) pairs built from small offsets around the five
/// boundary anchors plus near-maximum lengths: `validate_ptr_len`
/// accepts exactly when the pointer is inside the user window, the
/// pointer is alignment-clean, the length is nonzero, and the checked
/// sum stays at or below the user top; every other pair classifies to
/// exactly the reference arm (kernel pointer, hole pointer, zero
/// length, misalignment, or wrap/window-exceeding length), and
/// nothing panics.
// CEP:ID: CS-e32
// CEP:WHAT: Proves the pointer/length validator is an exact classifier over the bounded probe space.
// CEP:WHY: Discharges the TM-2 malicious-argument obligation for buffer ranges (design.md 12.4 ABI, design.md 4.4 user memory interfaces): kernel pointers, hole pointers, zero lengths, misaligned pointers, and wrapping or window-exceeding ranges each classify to the documented typed arm, and acceptance is exactly the documented conjunction.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bounds: pointers are offsets of at most PROBE_OFFSET_MAX from the five boundary anchors; lengths are at most PROBE_OFFSET_MAX or at least u64::MAX minus PROBE_OFFSET_MAX (the wrap arm); the alignment is the shipped BUF_ALIGNMENT.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_pointer_length_validation_exact; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(12)]
fn proof_pointer_length_validation_exact() {
    let anchor_sel: u8 = kani::any();
    kani::assume((anchor_sel as usize) < PROBE_ANCHOR_COUNT);
    let offset: u64 = kani::any();
    kani::assume(offset <= PROBE_OFFSET_MAX);
    let ptr = PROBE_ANCHORS[anchor_sel as usize] + offset;
    let len: u64 = kani::any();
    kani::assume(len <= PROBE_OFFSET_MAX || len >= u64::MAX - PROBE_OFFSET_MAX);
    let decision = validate_ptr_len(ptr, len, BUF_ALIGNMENT);
    let kernel_ptr = ptr >= KERNEL_BASE;
    let user_ptr = ptr < USER_TOP;
    let aligned = ptr & (BUF_ALIGNMENT - 1) == 0;
    let nonzero = len > 0;
    let fits = ptr.checked_add(len).is_some_and(|end| end <= USER_TOP);
    let expected = if kernel_ptr {
        Err(SyscallError::BadPointer)
    } else if !user_ptr {
        Err(SyscallError::NonCanonical)
    } else if !nonzero {
        Err(SyscallError::BadLength)
    } else if !aligned {
        Err(SyscallError::BadAlignment)
    } else if !fits {
        Err(SyscallError::BadLength)
    } else {
        Ok(())
    };
    assert_eq!(decision, expected, "validator disagrees with the reference");
    let accepted = user_ptr && aligned && nonzero && fits;
    assert_eq!(
        decision.is_ok(),
        accepted,
        "acceptance is not the documented conjunction"
    );
}
