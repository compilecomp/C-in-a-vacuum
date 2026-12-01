// CEP:FILE: source/kernel/civ-time/src/proofs_mono.rs
// CEP:WHAT: The Kani harness for the monotonic-time model: comparison totality, antisymmetry, and wrap safety over the complete symbolic u64 pair space, including the antipodal ambiguity and the u64::MAX to zero boundary.
// CEP:WHY: design.md 16.1 and CIV-REQ-001 make the wraparound-safe order relation a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped source with an exhaustive input domain rather than sampled pairs.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: The input domain is the complete symbolic u64 pair space (no sampling bound); the boundary probes use u64::MAX and the antipodal separation HALF_DOMAIN.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_monotonic_comparison_totality; log in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the untrusted-timestamp adversary with kani::any over the full u64 space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-time --harness proof_monotonic_comparison_totality
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source with an exhaustive symbolic domain (every u64 pair), so the classification property is proven for the whole input space, not a bound; unbounded universality is not at issue because the domain is finite and fully covered.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the monotonic-time model.
//!
//! The harness runs against the same source the kernel ships; the
//! input domain is the complete u64 pair space.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mono::MonotonicTime;

/// Harness: monotonic comparison totality. Over the complete symbolic
/// u64 pair space, every pair is classified: equal stamps classify as
/// neither before nor after with zero distance, distinct pairs below
/// the antipodal separation classify as exactly one direction with
/// anticommutativity, and the antipodal pair at exactly HALF_DOMAIN
/// classifies as neither (the documented ambiguity). The u64::MAX to
/// zero boundary is checked explicitly: MAX precedes zero at modular
/// distance one, and advance wraps there.
// CEP:ID: CS-b42
// CEP:WHAT: Proves the monotonic order is total, anticommutative, and wrap-safe at the u64 boundary, with the antipodal ambiguity classified.
// CEP:WHY: Discharges the design.md 16.1 time-measurement order obligation over the full domain (CIV-REQ-001): no pair of stamps panics or double-classifies, and the wrap boundary behaves as documented.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): the input domain is exhaustive, so this harness has no sampling bound.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_monotonic_comparison_totality; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(8)]
fn proof_monotonic_comparison_totality() {
    let first: u64 = kani::any();
    let second: u64 = kani::any();
    let early = MonotonicTime::from_nanos(first);
    let late = MonotonicTime::from_nanos(second);
    let forward = second.wrapping_sub(first);

    if first == second {
        assert!(!early.before(late), "equal stamps classified as ordered");
        assert!(!early.after(late), "equal stamps classified as ordered");
        assert_eq!(early.elapsed_since(late), 0, "equal stamps report distance");
    } else if forward == crate::mono::HALF_DOMAIN {
        assert!(
            !early.before(late) && !late.before(early),
            "antipodal pair classified despite the documented ambiguity"
        );
    } else {
        let classified = forward < crate::mono::HALF_DOMAIN;
        assert_eq!(
            early.before(late),
            classified,
            "before disagrees with the modular distance"
        );
        assert_eq!(
            late.before(early),
            !classified,
            "the order is not antisymmetric"
        );
        assert_eq!(
            early.after(late),
            !classified,
            "after disagrees with before"
        );
    }

    let maximum = MonotonicTime::from_nanos(u64::MAX);
    let zero = MonotonicTime::from_nanos(0);
    assert!(maximum.before(zero), "the wrap boundary lost its order");
    assert!(!zero.before(maximum), "the wrap boundary double-classified");
    assert_eq!(zero.elapsed_since(maximum), 1, "the wrap boundary distance");
    let mut counter = MonotonicTime::from_nanos(u64::MAX);
    counter.advance(1);
    assert_eq!(counter.nanos(), 0, "advance did not wrap at the boundary");
}
