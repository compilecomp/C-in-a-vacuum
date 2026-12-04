// CEP:FILE: source/kernel/civ-rng/src/proofs_estimate.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the 800-90B 6.3.1 estimator (ticket CEP-108): the fixed-point core's refusal classification and conservative-low claim bound against an independent plain floor reference, the ceiling square root's exactness (k*k >= x and (k-1)^2 < x) over the bounded product domain, and the pool wiring's accounting exactness and refusal transactionality over a symbolic window.
// CEP:WHY: design.md 9.4 and standards 54.1 (FV prime law) require the estimator's fail-closed classification, its rounding direction (the claim may never exceed the uncorrected floor — that is the security property), and the transactional batch write to be discharged mechanically over symbolic adversarial inputs, not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample trace; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models, declared per harness: the core over symbolic (c_max, sample_count) pairs with c_max <= 8 and sample_count <= 9 (every refusal class except the over-bound RequestTooLarge arm is reachable in that space; the over-bound arm is host-pinned by the CS-c123 matrix at 4096/4097), the square root over symbolic x < 2^58 (the estimator's t = m*den0 bound from the estimate.rs CEP:ASSUMES derivation), and the wiring over a symbolic window of at most 8 full-u64 samples into a 16-slot pool pre-filled with one symbolic sample. Per-harness unwind bounds are declared via #[kani::unwind] on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bounds are covered by the host matrix (CS-c122..CS-c127), and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-rng --harness <name> per harness; recorded runs in verification/evidence/kani/; registry entries CS-b58..CS-b60.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full u64 sample space (wiring) and the bounded count space (core), and the references are computed independently in the harness (the plain floor by shift comparisons, the most-common count by a fresh pairwise scan), never from the crate's own predicates.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/proof-registry.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-rng
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: count pairs up to (8, 9), square-root inputs below 2^58, windows up to 8 samples over the full u64 sample space, a 16-slot pool; the over-bound refusal arm (window 4097), the cap and PoolFull refusal arms of the wiring, and windows longer than 8 are covered by the host matrix (CS-c123/CS-c126), and unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the runtime checked arithmetic and the fail-closed error taxonomy. The wiring harness CS-b60 stubs the estimator dependency to its documented contract after three OOM-killed forms (the estimator's own correctness is discharged by CS-b58 and the counting matrices; see CS-b60's CEP:ASSUMES for the full restructure history); the un-stubbed forms are the declared resource-limited family, never a pass.
// CEP:FV-AXIOMS: kani::assume(c_raw <= 8) and kani::assume(n_raw <= 9) in the core harness (bounded count space; the host matrix covers the full domain up to 4096), kani::assume(x < 2^58) in the square-root harness (the estimator's proven product bound), and kani::assume(use_len <= 8) in the wiring harness (the window bound); the wiring harness additionally stubs the estimator dependency to its documented contract via kani::stub (see CS-b60's CEP:ASSUMES); no other assumptions.
//! Kani proof harnesses for the 800-90B 6.3.1 estimator.
//!
//! Every harness runs against the same source the kernel ships; there is no
//! separate abstract model to drift out of sync. Bounds are declared per
//! harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::RngError;
use crate::estimate::{ceil_sqrt, most_common_value_bits};
use crate::estimate::{MostCommonValueEstimate, MAX_ESTIMATE_WINDOW, MIN_ESTIMATE_WINDOW};
use crate::pool::EntropyPool;

/// Core harness bound: symbolic c_max range.
const CORE_C_MAX: u8 = 8;
/// Core harness bound: symbolic sample-count range.
const CORE_SAMPLES: u8 = 9;
/// Square-root harness bound: the estimator's t = m*den0 product bound.
const SQRT_BOUND: u64 = 1u64 << 58;
/// Wiring harness window capacity.
const WIRING_WINDOW: usize = 8;
/// Wiring harness backing capacity (window plus the pre-filled sample).
const WIRING_BACKING: usize = 16;
/// Wiring harness log2 shift-search ceiling, mirrored for the reference.
const REFERENCE_H_MAX: u32 = 64;

/// Harness: estimator core classification and conservative-low bound. For
/// every symbolic (c_max, sample_count) pair in the bounded space, the core
/// returns exactly the refusal whose predicate holds (empty
/// InvalidArgument, singleton WindowTooSmall, count-above-window
/// InvalidArgument, degenerate zero-count InvalidEntropyClaim) or the
/// measured bits, which are at most the independent plain floor
/// (the largest h with c * 2^h <= sample_count, computed in the harness by
/// checked shifts — never from the estimator's own arithmetic), are zero
/// exactly-when clamped for the constant window (c == n), and the call is
/// deterministic.
// CEP:ID: CS-b58
// CEP:WHAT: Proves most_common_value_bits classifies the bounded (c_max, sample_count) space exactly into its refusal arms, returns a claim at or below the independent plain floor (the conservative-low direction: the correction and the ceil rounding can only lower the claim, never raise it above the uncorrected estimate), returns zero for the constant window, and is deterministic.
// CEP:WHY: design.md 9.4 and ticket CEP-108: the estimator is the trust anchor replacing caller assertions, so its worst case must be pinned — a claim above the plain floor would mean the fixed-point rounding inflates the seeding budget (the exact defect class the ticket exists to close), and a misclassified refusal would silently admit a degenerate count into the arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): c_max <= 8, sample_count <= 9 via kani::assume (the host matrix CS-c122/CS-c123 covers the full domain through 4096); the RequestTooLarge over-bound arm is outside this space by declaration.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run in verification/evidence/kani/; registry CS-b58.
#[kani::proof]
#[kani::unwind(64)]
fn proof_estimate_core_classification() {
    let c_raw: u8 = kani::any();
    let n_raw: u8 = kani::any();
    kani::assume(c_raw <= CORE_C_MAX);
    kani::assume(n_raw <= CORE_SAMPLES);
    let c = u64::from(c_raw);
    let n = u64::from(n_raw);
    let result = most_common_value_bits(c, n);
    match result {
        Ok(bits) => {
            assert!(n >= 2, "Ok requires the formula domain");
            assert!(c >= 1 && c <= n, "Ok requires a valid count");
            // Independent reference: the plain floor floor(-log2(c/n)) as
            // the largest h with c * 2^h <= n, by checked shifts.
            let mut plain: u32 = 0;
            while plain < REFERENCE_H_MAX {
                let doubled = c.checked_shl(plain + 1);
                match doubled {
                    Some(value) if value <= n => plain += 1,
                    _ => break,
                }
            }
            assert!(
                u32::from(bits) <= plain,
                "the measured claim must never exceed the plain floor"
            );
            if c == n {
                assert_eq!(bits, 0, "the constant window must clamp to zero bits");
            }
            assert_eq!(
                most_common_value_bits(c, n).ok(),
                Some(bits),
                "the core must be deterministic"
            );
        }
        Err(RngError::InvalidArgument) => {
            assert!(
                n == 0 || c > n,
                "InvalidArgument must mean an empty pair or a count above the window"
            );
        }
        Err(RngError::WindowTooSmall) => {
            assert_eq!(
                n, 1,
                "WindowTooSmall must mean exactly the singleton window"
            );
        }
        Err(RngError::InvalidEntropyClaim) => {
            assert!(
                n >= 2 && c == 0,
                "the degenerate zero-count must be the only above-width class"
            );
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}

/// Harness: ceiling square root exactness over the estimator's product
/// domain. For every symbolic x below 2^58 (the t = m*den0 bound), the
/// returned k satisfies k*k >= x (the ceiling) and, for x >= 1,
/// (k-1)*(k-1) < x (the minimality), and k == 0 exactly when x == 0.
// CEP:ID: CS-b59
// CEP:WHAT: Proves ceil_sqrt is the exact ceiling square root on the bounded domain: k*k >= x, (k-1)^2 < x for x >= 1, k == 0 iff x == 0, with no panic and no overflow (k <= 2^29 in-domain, so the squares are exact).
// CEP:WHY: The ceiling direction at the square root is the estimator's only rounding step; if it were a floor (or wrong), p_tilde would under-estimate and the entropy claim would over-claim — the exact opposite of the ticket's required direction — so the ceiling property is discharged mechanically.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): x < 2^58 via kani::assume (the estimator's proven t bound; floor_sqrt itself is total over the full u64 domain).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run in verification/evidence/kani/; registry CS-b59.
#[kani::proof]
#[kani::unwind(48)]
fn proof_ceil_sqrt_exact() {
    let x: u64 = kani::any();
    kani::assume(x < SQRT_BOUND);
    let k = ceil_sqrt(x);
    if x == 0 {
        assert_eq!(k, 0, "the zero product must yield the zero correction");
    } else {
        assert!(k >= 1, "a positive product needs a positive ceiling root");
        let square = k.checked_mul(k).unwrap_or(u64::MAX);
        assert!(square >= x, "the ceiling root must satisfy k*k >= x");
        let smaller = k - 1;
        let small_square = smaller.checked_mul(smaller).unwrap_or(u64::MAX);
        assert!(
            small_square < x,
            "the ceiling root must be minimal: (k-1)*(k-1) < x"
        );
    }
}

/// Contract-conforming stub of [`estimate_most_common_value`] for the
/// wiring harness (the standards 65.7 restructure; see CS-b60's
/// CEP:ASSUMES): identical refusal classification (empty, singleton,
/// over-bound), identical return shape, and a fixed in-domain estimate
/// (c_max = 1, bits = 1 — a valid window estimate whose nonzero claim
/// exercises the accounting path the real estimator only produces at
/// larger windows). The real estimator's correctness is discharged by
/// CS-b58 (the core) and the host counting matrices CS-c122/CS-c125.
// CEP:WHAT: Stubs estimate_most_common_value for the wiring model: the documented refusal classification over the window form and a fixed contract-shape estimate otherwise.
// CEP:WHY: The wiring harness's resource-limited restructure (three OOM-killed un-stubbed forms): stubbing the dependency bounds the count and multiplier circuits while the function under test (accumulate_measured) runs real and unmodified.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over every window form.
// CEP:ASSUMES: Proof-time only (cfg(kani), used by CS-b60's kani::stub).
// CEP:COST: O(1).
// CEP:EVIDENCE: the CS-b60 recorded run (verification/evidence/kani/civ-rng-cs-b60-pool-wiring.log).
fn stub_estimate_conforming(window: &[u64]) -> Result<MostCommonValueEstimate, RngError> {
    if window.is_empty() {
        return Err(RngError::InvalidArgument);
    }
    if window.len() < MIN_ESTIMATE_WINDOW {
        return Err(RngError::WindowTooSmall);
    }
    if window.len() > MAX_ESTIMATE_WINDOW {
        return Err(RngError::RequestTooLarge);
    }
    Ok(MostCommonValueEstimate {
        samples: window.len(),
        c_max: 1,
        bits: 1,
    })
}

/// Harness: estimator-to-pool wiring over a contract-conforming estimator
/// stub. For every symbolic window of at most 8 full-u64 samples into a
/// 16-slot pool pre-filled with one symbolic sample, accumulate_measured
/// either measures and commits exactly (the accounting advances by the
/// window length and by window-length times the returned measured claim,
/// the samples land in ring order behind the pre-filled slot, and the
/// returned estimate carries the stub's contract shape) or refuses before
/// touching the pool (empty InvalidArgument, singleton WindowTooSmall —
/// accounting, ring position, and backing bytes unchanged).
// CEP:ID: CS-b60
// CEP:WHAT: Proves accumulate_measured is transactional and exact on the bounded model with the estimator dependency stubbed to its documented contract: Ok advances the sample count by the window length and the bit account by window-length times the returned measured claim (the stub returns one bit, so the nonzero-bits accounting flow IS in the model), stores the window's samples in ring order behind the pre-filled slot, returns the contract-shaped estimate, and every refusal leaves the accounting and backing byte-identical; no panic over the full u64 sample space on the wiring path.
// CEP:WHY: design.md 9.4 and ticket CEP-108: this is the path where claims stop being caller-asserted, so the wiring must not corrupt the ledger it replaces — a partial window commit or a mis-accounted measured claim would re-open the exact inflation defect the estimator exists to close (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds (file header FV-REFINEMENT and verification/proof-registry.json): window length <= 8 via kani::assume with full-u64 symbolic values, and the estimator dependency estimate_most_common_value STUBBED to its documented contract via kani::stub (the stub refuses empty and singleton windows exactly as the real front end, returns the contract shape samples == window length, c_max == 1, bits == 1 otherwise — a valid in-domain estimate whose nonzero claim exercises the accounting path the real estimator only produces at larger windows) — the decomposition is sound because accumulate_measured (the pool wiring, the function under test) is exercised REAL and unmodified while the estimator's own correctness is discharged separately by CS-b58 (the core, VERIFIED) and the host counting matrices CS-c122/CS-c125 (the window front end, full-u64 windows); the over-bound refusal arm, the cap and PoolFull refusal arms, and windows longer than 8 are host-pinned by the CS-c123/CS-c126 matrices. RESTRUCTURED three times from the first-recorded form (standards 65.7): the original harness ran the real estimator over full-u64 symbolic values and a full O(N^2) in-harness recount — 1.1 million steps, 168942 VCCs, OOM-killed; the second form (O(N) symbolic-index recount) still OOM-killed at 822626 steps and 30384 VCCs; the third form (8-bit alphabet, no recount) still OOM-killed — the cost driver being the 64x64 unwinding grid of the estimator's count loops times the binary-search multiplier circuits, which no alphabet reduction removes (all logs preserved); the final form stubs the dependency per the verifier's own resource guidance, keeps every transactional/accounting/order/refusal property of the function under test, and even strengthens the model by covering the nonzero-bits accounting flow; the earlier forms are the declared resource-limited family, never a pass.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run in verification/evidence/kani/; registry CS-b60.
#[kani::proof]
#[kani::unwind(64)]
#[kani::stub(crate::estimate::estimate_most_common_value, stub_estimate_conforming)]
fn proof_estimate_pool_wiring() {
    let mut window_storage = [0u64; WIRING_WINDOW];
    let mut index = 0;
    while index < WIRING_WINDOW {
        window_storage[index] = kani::any();
        index += 1;
    }
    let use_len: u8 = kani::any();
    kani::assume(use_len <= WIRING_WINDOW as u8);
    let len = use_len as usize;
    let window = &window_storage[..len];

    let mut backing = [0u64; WIRING_BACKING];
    let pre_sample: u64 = kani::any();
    // The pool borrows the backing inside the scope; the assertions that
    // read the backing run after the borrow ends (the accounting witnesses
    // and the estimate are Copy and leave with the tuple).
    let (result, before, after) = {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        pool.accumulate(pre_sample, 1)
            .expect("the pre-fill claim is in range");
        let before = pool.accounting();
        let result = pool.accumulate_measured(window);
        let after = pool.accounting();
        (result, before, after)
    };
    match result {
        Ok(estimate) => {
            assert!(len >= 2, "a measured commit requires the formula domain");
            assert_eq!(estimate.samples, len);
            // The stub's contract shape (the real estimator's count
            // exactness is discharged by CS-b58 and the host counting
            // matrices CS-c122/CS-c125; see the CEP:ASSUMES stub note).
            assert_eq!(estimate.c_max, 1);
            assert_eq!(estimate.bits, 1);
            assert_eq!(after.samples, before.samples + len);
            assert_eq!(
                after.bits,
                before.bits + (len as u32) * u32::from(estimate.bits),
                "the account must advance by the window length times the measured claim"
            );
            // Ring-order landing behind the pre-filled slot.
            let mut slot = 0;
            while slot < len {
                assert_eq!(backing[before.samples + slot], window[slot]);
                slot += 1;
            }
        }
        Err(RngError::InvalidArgument) => {
            assert_eq!(len, 0, "the empty window must be the only empty-class arm");
            assert_eq!(after, before, "the refusal must not move the account");
            assert_eq!(backing[0], pre_sample, "the pre-fill sample must survive");
            let mut slot = 1;
            while slot < WIRING_BACKING {
                assert_eq!(backing[slot], 0, "the refusal must write no slot");
                slot += 1;
            }
        }
        Err(RngError::WindowTooSmall) => {
            assert_eq!(
                len, 1,
                "the singleton window must be the only small-class arm"
            );
            assert_eq!(after, before, "the refusal must not move the account");
            assert_eq!(backing[0], pre_sample, "the pre-fill sample must survive");
            let mut slot = 1;
            while slot < WIRING_BACKING {
                assert_eq!(backing[slot], 0, "the refusal must write no slot");
                slot += 1;
            }
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}
