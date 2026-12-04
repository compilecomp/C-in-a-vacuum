// CEP:FILE: source/kernel/civ-rng/tests/estimate_tests.rs
// CEP:WHAT: Adversarial regression matrices for the 800-90B 6.3.1 Most Common Value estimator and its pool wiring (ticket CEP-108): hand-computed exact known-answer vectors for the fixed-point core (the p_hat = 0.4 class, the all-distinct ladder, the constant and near-constant clamps, the degenerate zero count), the refusal taxonomy with transactional byte-identity, the conservative-direction probes (the correction and the ceil rounding can only lower the claim), the window-counting and N-boundary classes, the measured-accounting wiring with the two-surface coexistence, and determinism with permutation invariance.
// CEP:WHY: Standards 61.1, 61.3, and 66.1, plus the KAT-first discipline: the estimator is the trust anchor that replaces caller-asserted claims, so its arithmetic is pinned against hand-computed exact vectors BEFORE the wiring is trusted (any mismatch means the arithmetic is wrong), its rounding direction is pinned to conservative-low (an over-claim re-opens the ticket's defect class), and every refusal is pinned transactional (a partial window commit would corrupt the ledger the estimator exists to protect).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-108
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; the code under test is no_std, allocation-free, and float-free (the expected bit values are hand-computed exact integer results, cross-derived with an independent Python exact-rational transcription offline; the 800-90B PDF is cited, not fetched); the 4096-sample boundary windows allocate 32 KiB stack backings.
// CEP:COST: offline; the 4096-length counting windows run the O(N^2) exact count (about 16.7 million comparisons each, a fraction of a second), everything else is constant work.
// CEP:EVIDENCE: cargo test -p civ-rng output recorded in the gate logs; Kani harnesses CS-b58..CS-b60.
// CEP:SECURITY: Scenarios model adversarial callers: empty, singleton, and over-bound windows, degenerate counts, constant and near-constant sources, cap-forging projections, full rings, and permuted/re-named windows probing the count invariance.
// CEP:TEST-CLASS: Integration (KAT-dominant with adversarial boundaries)
// CEP:TEST-TARGET: civ-rng most_common_value_bits, estimate_most_common_value, EntropyPool::accumulate_measured
// CEP:TEST-QUOTA: 6 scenario suites in this file (CS-c122..CS-c127), about 120 assertion scenarios
// CEP:TEST-DISTRIBUTION: KAT-dominant (the exact vectors are the correctness oracle) with adversarial boundary, refusal, transactionality, and direction suites; happy-path behavior is the baseline of each KAT
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-rng gate log

//! KAT, boundary, direction, wiring, and determinism matrices for the
//! 800-90B 6.3.1 Most Common Value estimator.

use civ_rng::estimate::{most_common_value_bits, MAX_ESTIMATE_WINDOW};
use civ_rng::pool::MAX_SAMPLE_ENTROPY_BITS;
use civ_rng::{estimate_most_common_value, EntropyPool, MostCommonValueEstimate, RngError};

/// The p_hat = 0.4 worked-example count pair (NIST SP 800-90B 6.3.1 class,
/// scaled to the model's window bound): c = 400 of N = 1000.
const P04_COUNT: u64 = 400;
/// The p_hat = 0.4 window length.
const P04_WINDOW: u64 = 1000;
/// Expected measured bits for the p_hat = 0.4 class (the exact floor of
/// -log2(0.4 + 2.576*sqrt(0.4*0.6/999)) = -log2(0.43992...) in [1, 2)).
const P04_BITS: u8 = 1;
/// The all-distinct 100-sample window's expected bits.
const DISTINCT_100_BITS: u8 = 4;
/// The all-distinct ladder window sizes.
const LADDER_SIZES: [usize; 12] = [8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4095, 4096, 24];
/// The all-distinct ladder expected bits, index-aligned with LADDER_SIZES.
const LADDER_BITS: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 10, 2];
/// KAT pairs (c_max, sample_count) for the core, hand-computed exactly.
const CORE_KAT: [(u64, u64, u8); 31] = [
    (400, 1000, 1),
    (250, 1000, 1),
    (100, 1000, 3),
    (10, 1000, 5),
    (3, 1000, 7),
    (2, 1000, 7),
    (4, 1000, 6),
    (1, 1000, 8),
    (500, 1000, 0),
    (999, 1000, 0),
    (1, 100, 4),
    (2, 100, 4),
    (17, 100, 1),
    (99, 100, 0),
    (50, 100, 0),
    (1, 2, 0),
    (2, 2, 0),
    (5, 10, 0),
    (9, 10, 0),
    (16, 64, 1),
    (32, 64, 0),
    (34, 512, 3),
    (3, 512, 6),
    (6, 512, 5),
    (1, 512, 7),
    (511, 512, 0),
    (2, 4096, 9),
    (8, 4096, 8),
    (16, 4096, 7),
    (64, 4096, 5),
    (256, 4096, 3),
];
/// Additional KAT pairs exercising the clamp and high-count classes.
const CORE_KAT_CLAMP: [(u64, u64, u8); 14] = [
    (400, 4096, 3),
    (1024, 4096, 1),
    (2048, 4096, 0),
    (2047, 4096, 0),
    (4000, 4096, 0),
    (1, 4095, 10),
    (1, 3, 0),
    (2, 3, 0),
    (3, 3, 0),
    (1, 5, 0),
    (2, 5, 0),
    (1, 4094, 10),
    (2, 2048, 8),
    (1, 1024, 8),
];
/// Constant-window sizes whose measured bits must be zero (c = n).
const CONSTANT_SIZES: [u64; 7] = [2, 3, 5, 10, 100, 1000, 4096];
/// Strict conservative-direction pairs: (c, n, expected bits, plain floor).
const STRICT_DIRECTION: [(u64, u64, u8, u32); 10] = [
    (1, 100, 4, 6),
    (1, 1000, 8, 9),
    (1, 4096, 10, 12),
    (2, 4096, 9, 11),
    (1, 64, 4, 6),
    (16, 64, 1, 2),
    (1, 16, 2, 4),
    (1, 2048, 9, 11),
    (1, 512, 7, 9),
    (2, 100, 4, 5),
];
/// Near-constant pairs whose correction pushes p_tilde to the min(1, .)
/// clamp (zero measured bits).
const CLAMP_PAIRS: [(u64, u64); 6] = [
    (99, 100),
    (999, 1000),
    (511, 512),
    (9, 10),
    (2047, 4096),
    (4000, 4096),
];
/// Backing for the wiring scenarios (holds the 100-sample windows).
const WIRING_BACKING: usize = 128;
/// The all-distinct wiring window length.
const WIRING_WINDOW: usize = 100;
/// Measured bits of the all-distinct 100 window.
const WIRING_BITS: u8 = 4;
/// Total measured claim of the all-distinct 100 window.
const WIRING_TOTAL_BITS: u32 = 400;
/// Claims that prefill the account to 3696 bits (57 full claims plus 48).
const CAP_EXACT_FILL: u32 = 57;
/// The partial claim completing the 3696-bit prefill (57*64 + 48).
const CAP_EXACT_PARTIAL: u8 = 48;
/// Backing for the exact-on-cap scenario (58 prefill samples plus the
/// 100-sample window).
const CAP_EXACT_BACKING: usize = 192;
/// Prefill total: 3696 = 4096 - 400, so the measured window lands exactly
/// on the cap.
const CAP_EXACT_PREFILL: u32 = 3696;

/// Builds an all-distinct window of the given length (values 0..len).
fn distinct_window(len: usize) -> Vec<u64> {
    (0..len as u64).collect()
}

/// Builds a window with one value repeated `common` times and the rest
/// distinct (the p_hat = common/len shape).
// CEP:WHAT: Constructs a biased window of the given length with one value repeated common times and the rest distinct, for KAT and permutation scenarios.
// CEP:WHY: The estimator's KAT and invariance matrices need deterministic windows with an exact most-common-value count.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: Host test target (Vec allocation is test-only).
// CEP:COST: O(len).
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_kat_exact_vectors, test_estimator_determinism_and_permutation_invariance.
fn biased_window(len: usize, common: usize, value: u64) -> Vec<u64> {
    let mut window: Vec<u64> = vec![value; common];
    let mut next: u64 = value.wrapping_add(0x1000);
    while window.len() < len {
        window.push(next);
        next = next.wrapping_add(1);
    }
    window
}

/// The plain (uncorrected) floor of -log2(c/n): the largest h with
/// c * 2^h <= n, by checked shifts — the independent reference the
/// measured claim must never exceed.
// CEP:WHAT: Computes the uncorrected plain floor of -log2(c/n) by checked shifts as the conservative-direction reference.
// CEP:WHY: The CS-c124 direction matrix needs a reference computed independently of the estimator's own arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over 1 <= c <= n.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1): at most 64 checked shifts.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_conservative_direction_probes.
fn plain_floor(c: u64, n: u64) -> u32 {
    let mut h: u32 = 0;
    while h < 64 {
        match c.checked_shl(h + 1) {
            Some(value) if value <= n => h += 1,
            _ => break,
        }
    }
    h
}

// CEP:ID: CS-c122
// CEP:WHAT: The hand-computed exact known-answer vectors for the fixed-point core: the p_hat = 0.4 class (N = 1000, c = 400 -> 1 bit), the full KAT table over (c, n) pairs spanning 0.00098 <= p_hat <= 0.9995 including the 1000/512/4096 families, the constant-window clamps (c = n -> 0 bits for seven sizes), the near-constant and max-m product classes (c = 2048 of 4096), and the degenerate zero-count refusal (c = 0 -> RngError::InvalidEntropyClaim).
// CEP:WHY: KAT-first discipline (the brief's rule 0): the estimator's arithmetic is pinned against independently hand-computed exact integer results BEFORE any wiring, doc, or claim; a mismatch here means the arithmetic is wrong, not the vector — the exact defect shape (corrupted constants, wrong decomposition) that the CEP-107 KAT repairs demonstrated.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; expected values are exact integer fixed-point results cross-derived offline with an independent Python exact-rational transcription of the 6.3.1 formula (no floats on either side).
// CEP:COST: offline; constant work per vector.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_kat_exact_vectors.
#[test]
fn test_estimator_kat_exact_vectors() {
    // The p_hat = 0.4 worked-example class (the ticket's named case).
    assert_eq!(
        most_common_value_bits(P04_COUNT, P04_WINDOW).ok(),
        Some(P04_BITS),
        "the p_hat = 0.4 class must measure exactly 1 bit"
    );
    // The full KAT table.
    for &(c, n, bits) in &CORE_KAT {
        assert_eq!(
            most_common_value_bits(c, n).ok(),
            Some(bits),
            "KAT mismatch at (c = {c}, n = {n})"
        );
    }
    for &(c, n, bits) in &CORE_KAT_CLAMP {
        assert_eq!(
            most_common_value_bits(c, n).ok(),
            Some(bits),
            "clamp KAT mismatch at (c = {c}, n = {n})"
        );
    }
    // The constant-window class: c = n means p_tilde = 1 and 0 bits.
    for &n in &CONSTANT_SIZES {
        assert_eq!(
            most_common_value_bits(n, n).ok(),
            Some(0),
            "the constant window at n = {n} must clamp to zero bits"
        );
    }
    // The degenerate zero-count class: the estimate would be unbounded
    // (p_tilde = 0), which is the above-sample-width refusal — never a
    // full-width claim.
    assert_eq!(
        most_common_value_bits(0, 100).err(),
        Some(RngError::InvalidEntropyClaim),
        "the degenerate zero count must refuse at the sample-width bound"
    );
    assert_eq!(
        most_common_value_bits(0, 2).err(),
        Some(RngError::InvalidEntropyClaim),
        "the degenerate zero count must refuse at the minimum window too"
    );
}

// CEP:ID: CS-c123
// CEP:WHAT: The refusal taxonomy with transactional byte-identity: the empty window (InvalidArgument), the singleton window (WindowTooSmall), the over-bound window at 4097 (RequestTooLarge) and the accepted boundary at 4096/4095, the core's count-above-window and empty-pair refusals, the precedence of the window-size arms over the count arms, the degenerate zero-count arm, the WindowTooSmall Display string, and the pool wiring's byte-identical refusals through accumulate_measured with both surfaces coexisting afterwards.
// CEP:WHY: Law 6 and standards 66.1: every degenerate input must fail closed with a nameable, stable class before any state is touched; a refusal that mutated the pool (or a misordered arm that classified a structurally invalid count as a domain refusal) would corrupt the ledger or mislead the caller's diagnostics.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the 4097-length window is the smallest over-bound window.
// CEP:COST: offline; one 4097-sample scan.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_refusal_taxonomy_and_transactionality.
#[test]
fn test_estimator_refusal_taxonomy_and_transactionality() {
    let empty: [u64; 0] = [];
    assert_eq!(
        estimate_most_common_value(&empty).err(),
        Some(RngError::InvalidArgument),
        "the empty window must refuse as the structural class"
    );
    let singleton = [7u64];
    assert_eq!(
        estimate_most_common_value(&singleton).err(),
        Some(RngError::WindowTooSmall),
        "the singleton window must refuse below the 6.3.1 minimum"
    );
    let over_bound = vec![0u64; MAX_ESTIMATE_WINDOW + 1];
    assert_eq!(
        estimate_most_common_value(&over_bound).err(),
        Some(RngError::RequestTooLarge),
        "the window one past the bound must refuse"
    );
    let at_bound = vec![5u64; MAX_ESTIMATE_WINDOW];
    let estimate =
        estimate_most_common_value(&at_bound).expect("the window at the bound must be accepted");
    assert_eq!(estimate.samples, MAX_ESTIMATE_WINDOW);
    assert_eq!(estimate.c_max, MAX_ESTIMATE_WINDOW);
    assert_eq!(estimate.bits, 0);
    let below_bound = distinct_window(MAX_ESTIMATE_WINDOW - 1);
    assert_eq!(
        estimate_most_common_value(&below_bound).unwrap().bits,
        10,
        "the 4095 all-distinct boundary must measure 10 bits"
    );
    // Core-domain refusals and their precedence.
    assert_eq!(
        most_common_value_bits(0, 0).err(),
        Some(RngError::InvalidArgument),
        "the empty count pair must refuse as the structural class"
    );
    assert_eq!(
        most_common_value_bits(1, 1).err(),
        Some(RngError::WindowTooSmall),
        "the singleton core pair must refuse below the minimum"
    );
    assert_eq!(
        most_common_value_bits(5, 1).err(),
        Some(RngError::WindowTooSmall),
        "the window-size arm must precede the count arm"
    );
    assert_eq!(
        most_common_value_bits(0, 1).err(),
        Some(RngError::WindowTooSmall),
        "the window-size arm must precede the degenerate count arm"
    );
    assert_eq!(
        most_common_value_bits(3, 2).err(),
        Some(RngError::InvalidArgument),
        "a count above the window must refuse as the structural class"
    );
    assert_eq!(
        most_common_value_bits(0, 4097).err(),
        Some(RngError::RequestTooLarge),
        "the bound arm must precede the degenerate count arm"
    );
    assert_eq!(
        most_common_value_bits(5000, 5000).err(),
        Some(RngError::RequestTooLarge),
        "an over-bound constant pair must refuse at the bound"
    );
    assert_eq!(
        RngError::WindowTooSmall.to_string(),
        "estimator window is below the minimum sample count",
        "the new refusal's Display string is part of the taxonomy contract"
    );
    // Transactional byte-identity of the wiring on estimator refusals.
    for window in [&empty[..], &singleton[..], &over_bound[..]] {
        let mut backing = [0u64; WIRING_BACKING];
        let refusal = {
            let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
            pool.accumulate(0xa11ce, MAX_SAMPLE_ENTROPY_BITS)
                .expect("prefill claim in range");
            let before = pool.accounting();
            assert_eq!(before.bits, 64);
            let refusal = pool
                .accumulate_measured(window)
                .expect_err("a degenerate window must refuse");
            assert_eq!(
                pool.accounting(),
                before,
                "refusals must not move the account"
            );
            refusal
        };
        assert!(
            matches!(
                refusal,
                RngError::InvalidArgument | RngError::WindowTooSmall | RngError::RequestTooLarge
            ),
            "the refusal must be an estimator class, got {refusal:?}"
        );
        assert_eq!(
            backing[0], 0xa11ce,
            "the prefill sample must survive untouched"
        );
        for (slot, &value) in backing.iter().enumerate().skip(1) {
            assert_eq!(
                value, 0,
                "a refusal must write no slot but the prefill's (slot {slot})"
            );
        }
    }
    // Both surfaces coexist after a refusal: the caller-asserted path still
    // accepts a manual claim.
    let mut backing = [0u64; WIRING_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    assert!(pool.accumulate_measured(&empty).is_err());
    pool.accumulate(0xb0b, 8)
        .expect("the manual surface must still accept after a measured refusal");
    assert_eq!(pool.accounting().bits, 8);
}

// CEP:ID: CS-c124
// CEP:WHAT: The conservative-direction probes: ten strict pairs where the measured claim is strictly below the independent plain floor (the 2.576 correction lowers the claim), a sweep asserting the claim never exceeds the plain floor across every KAT pair, and six near-constant pairs where the correction pushes p_tilde into the min(1, .) clamp (zero bits) — pinning that the ceil-rounded sqrt and the exact rational sum can only make the claim conservative-low, never above the uncorrected estimate.
// CEP:WHY: The rounding direction is the estimator's security property (ticket CEP-108): the fixed-point arithmetic replaced a real-valued formula, and a wrong rounding direction (floor at the sqrt, or a sum that under-counts the correction) would let the claim exceed the standard's intent and re-open the inflation defect; the plain floor reference is computed independently in the test by checked shifts, never from the estimator.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the plain floor is the exact floor of -log2(p_hat), itself an upper bound of the corrected floor (p_tilde >= p_hat), so the assertion is the weakened, purely-integer form of "claim <= exact real floor".
// CEP:COST: offline; constant work per pair.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_conservative_direction_probes; Kani harness CS-b58 proves the same bound over the bounded symbolic space.
#[test]
fn test_estimator_conservative_direction_probes() {
    for &(c, n, bits, plain) in &STRICT_DIRECTION {
        let measured = most_common_value_bits(c, n).expect("in-domain pair");
        assert_eq!(
            measured, bits,
            "direction KAT mismatch at (c = {c}, n = {n})"
        );
        assert_eq!(plain_floor(c, n), plain, "the plain-floor reference itself");
        assert!(
            u32::from(measured) < plain,
            "the correction must strictly lower the claim at (c = {c}, n = {n})"
        );
    }
    // The sweep: the claim never exceeds the plain floor on any KAT pair
    // (the ceil-rounded sqrt and the exact sum are conservative).
    for &(c, n, _bits) in &CORE_KAT {
        let measured = most_common_value_bits(c, n).expect("in-domain pair");
        assert!(
            u32::from(measured) <= plain_floor(c, n),
            "the claim must never exceed the plain floor at (c = {c}, n = {n})"
        );
    }
    for &(c, n, _bits) in &CORE_KAT_CLAMP {
        let measured = most_common_value_bits(c, n).expect("in-domain pair");
        assert!(
            u32::from(measured) <= plain_floor(c, n),
            "the claim must never exceed the plain floor at (c = {c}, n = {n})"
        );
    }
    // The clamp direction: near-constant windows measure zero because the
    // correction pushes p_tilde to (or past) 1.
    for &(c, n) in &CLAMP_PAIRS {
        assert_eq!(
            most_common_value_bits(c, n).ok(),
            Some(0),
            "the correction must clamp near-constant pairs to zero at (c = {c}, n = {n})"
        );
    }
}

// CEP:ID: CS-c125
// CEP:WHAT: The window-counting and N-boundary classes: the exact most-common-value count over all-distinct, one-pair, constant, 400/1000-biased, alternating, extreme-value (u64::MAX/0), and 50/50 windows; the all-distinct ladder (24, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4095, 4096 samples) with its exact measured bits; and the N-1/N/N+1 boundary classes at the 4096 bound (4095 and 4096 accepted with their bits, 4097 refused).
// CEP:WHY: The window front end turns raw samples into the (N, c_max) fact the formula consumes; a miscounted most common value (extreme values, ties, or boundary lengths) would measure the wrong claim while looking measured — and the boundary classes pin the domain gate the fixed-point bounds depend on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; ladder windows of up to 4096 samples use 32 KiB stack backings.
// CEP:COST: offline; the 4096-length windows run the O(N^2) exact count.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_window_counting_and_boundaries.
#[test]
fn test_estimator_window_counting_and_boundaries() {
    // All-distinct window: c_max = 1.
    let distinct = distinct_window(100);
    let estimate = estimate_most_common_value(&distinct).expect("in-domain window");
    assert_eq!(estimate.samples, 100);
    assert_eq!(estimate.c_max, 1);
    assert_eq!(estimate.bits, DISTINCT_100_BITS);
    // One-pair window: c_max = 2.
    let mut one_pair = distinct_window(100);
    one_pair[57] = one_pair[0];
    let estimate = estimate_most_common_value(&one_pair).expect("in-domain window");
    assert_eq!(estimate.c_max, 2);
    assert_eq!(estimate.bits, 4, "the one-pair window matches its KAT pair");
    // Constant window: c_max = n, zero bits.
    let constant = vec![0x5a5a_5a5a_u64; 100];
    let estimate = estimate_most_common_value(&constant).expect("in-domain window");
    assert_eq!(estimate.c_max, 100);
    assert_eq!(estimate.bits, 0);
    // The p_hat = 0.4 window construction: 400 copies plus 600 distinct.
    let biased = biased_window(1000, 400, 0xc0ffee);
    let estimate = estimate_most_common_value(&biased).expect("in-domain window");
    assert_eq!(estimate.c_max as u64, P04_COUNT);
    assert_eq!(
        estimate.bits, P04_BITS,
        "the 400/1000 window measures its KAT bits"
    );
    // Alternating two values: c_max = 50 of 100.
    let alternating: Vec<u64> = (0..100u64).map(|i| i % 2).collect();
    let estimate = estimate_most_common_value(&alternating).expect("in-domain window");
    assert_eq!(estimate.c_max, 50);
    assert_eq!(estimate.bits, 0);
    // Extreme values: u64::MAX and 0 as the two symbols.
    let extreme: Vec<u64> = (0..100)
        .map(|i| if i % 2 == 0 { u64::MAX } else { 0 })
        .collect();
    let estimate = estimate_most_common_value(&extreme).expect("in-domain window");
    assert_eq!(estimate.c_max, 50);
    assert_eq!(estimate.bits, 0);
    // The all-distinct ladder with exact bits.
    for (i, &len) in LADDER_SIZES.iter().enumerate() {
        let window = distinct_window(len);
        let estimate = estimate_most_common_value(&window).expect("in-domain window");
        assert_eq!(estimate.samples, len, "ladder length at index {i}");
        assert_eq!(estimate.c_max, 1, "the ladder windows are all-distinct");
        assert_eq!(estimate.bits, LADDER_BITS[i], "ladder bits at length {len}");
    }
    // A 50/50 window at the bound: c_max = 2048 of 4096.
    let half: Vec<u64> = (0..4096u64).map(|i| i % 2).collect();
    let estimate = estimate_most_common_value(&half).expect("in-domain window");
    assert_eq!(estimate.c_max, 2048);
    assert_eq!(estimate.bits, 0);
    // Extreme constant and mixed minimum windows.
    let extreme_pair = [u64::MAX, u64::MAX];
    let estimate = estimate_most_common_value(&extreme_pair).expect("in-domain window");
    assert_eq!(estimate.c_max, 2);
    assert_eq!(estimate.bits, 0);
    let mixed_pair = [0, u64::MAX];
    let estimate = estimate_most_common_value(&mixed_pair).expect("in-domain window");
    assert_eq!(estimate.c_max, 1);
    assert_eq!(estimate.bits, 0);
    // The N-1/N/N+1 boundary classes at the estimator bound.
    let below = distinct_window(MAX_ESTIMATE_WINDOW - 1);
    assert_eq!(estimate_most_common_value(&below).unwrap().bits, 10);
    let at = distinct_window(MAX_ESTIMATE_WINDOW);
    assert_eq!(estimate_most_common_value(&at).unwrap().bits, 10);
    let above = vec![0u64; MAX_ESTIMATE_WINDOW + 1];
    assert_eq!(
        estimate_most_common_value(&above).err(),
        Some(RngError::RequestTooLarge)
    );
}

// CEP:ID: CS-c126
// CEP:WHAT: The estimator-to-pool wiring: the measured window's exact accounting (samples 100, bits 400, the samples landing in ring order), the drain path after a measured fill (SeedMaterial 100/400, counters reset), the exact-on-cap landing (a 3696-bit prefill plus the measured 400 lands exactly on the 4096 cap and is accepted), the cap refusal with byte-identity (a 4000-bit prefill plus 400 projected over the cap), the PoolFull refusal with byte-identity, the estimator-first refusal precedence on a full pool, the two-surface coexistence and mixed accounting, the zero-bit measured window's slot semantics, the small-window commit, the fail-closed drain below the minimum after a zero-bit fill, and the determinism of the wiring.
// CEP:WHY: design.md 9.4 and ticket CEP-108: this is where claims stop being caller-asserted — the accounting must advance by exactly the measured claim (never a caller's number), the batch write must be all-or-nothing (a partial window commit would corrupt the ring and the ledger against the caller's drain record), and a zero-measurement must still fail closed at the seed minimum (a stuck source cannot fake a seed by flooding slots).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the wiring window is the all-distinct 100-sample window (4 measured bits, 400 total) whose KAT bits are pinned by CS-c122/CS-c125.
// CEP:COST: offline; constant-size windows and backings.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_pool_wiring; Kani harness CS-b60.
#[test]
fn test_estimator_pool_wiring() {
    let window = distinct_window(WIRING_WINDOW);
    // Measured accounting exactness, the drain path, and ring-order landing
    // (the pool borrows the backing inside the scope; the backing reads run
    // after the borrow ends, and the drain leaves the drained values in the
    // caller's store, so the order check is still the committed state).
    let mut backing = [0u64; WIRING_BACKING];
    let (estimate, accounting, drained, post_drain) = {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        let estimate = pool
            .accumulate_measured(&window)
            .expect("the measured window must commit");
        let accounting = pool.accounting();
        let drained = pool.drain_seed().expect("400 measured bits seed");
        let post_drain = pool.accounting();
        (estimate, accounting, drained, post_drain)
    };
    assert_eq!(
        estimate,
        MostCommonValueEstimate {
            samples: WIRING_WINDOW,
            c_max: 1,
            bits: WIRING_BITS,
        }
    );
    assert_eq!(accounting.samples, WIRING_WINDOW);
    assert_eq!(accounting.bits, WIRING_TOTAL_BITS);
    assert_eq!(drained.samples_consumed, WIRING_WINDOW);
    assert_eq!(drained.bits_consumed, WIRING_TOTAL_BITS);
    assert_eq!(post_drain.samples, 0);
    assert_eq!(post_drain.bits, 0);
    for i in 0..WIRING_WINDOW {
        assert_eq!(backing[i], window[i], "sample {i} must land in ring order");
    }
    // The exact-on-cap landing: prefill 3696, measure 400, land exactly on
    // 4096 and be accepted (the cap check is inclusive, as on accumulate).
    let mut backing = [0u64; CAP_EXACT_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    for _ in 0..CAP_EXACT_FILL {
        pool.accumulate(0xd00d, MAX_SAMPLE_ENTROPY_BITS)
            .expect("prefill claim in range");
    }
    pool.accumulate(0xd00d, CAP_EXACT_PARTIAL)
        .expect("partial prefill claim in range");
    assert_eq!(pool.accounting().bits, CAP_EXACT_PREFILL);
    pool.accumulate_measured(&window)
        .expect("the measured window must land exactly on the cap");
    assert_eq!(pool.accounting().bits, 4096);
    assert_eq!(
        pool.accounting().samples,
        CAP_EXACT_FILL as usize + 1 + WIRING_WINDOW
    );
    // The cap refusal with byte-identity: prefill 4000, project 4400.
    let mut backing = [0u64; WIRING_BACKING];
    let prefill_value = 0xe1ecu64;
    let refusal = {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        for _ in 0..62 {
            pool.accumulate(prefill_value, MAX_SAMPLE_ENTROPY_BITS)
                .expect("prefill claim in range");
        }
        pool.accumulate(prefill_value, 32)
            .expect("prefill claim in range");
        let before = pool.accounting();
        let refusal = pool
            .accumulate_measured(&window)
            .expect_err("the projected over-cap bits must refuse");
        assert_eq!(
            pool.accounting(),
            before,
            "the cap refusal must not move the account"
        );
        refusal
    };
    assert_eq!(
        refusal,
        RngError::EntropyCapExceeded,
        "the projected 4400 bits must be refused, not saturated"
    );
    for (slot, &value) in backing.iter().enumerate().take(63) {
        assert_eq!(value, prefill_value, "prefill slot {slot} must survive");
    }
    for (slot, &value) in backing.iter().enumerate().skip(63) {
        assert_eq!(
            value, 0,
            "the cap refusal must write no further slot (slot {slot})"
        );
    }
    // The PoolFull refusal with byte-identity: the first measured window
    // (the values 0..99 in ring order) stays exactly in place.
    let mut backing = [0u64; WIRING_BACKING];
    let refusal = {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        let first = distinct_window(WIRING_WINDOW);
        pool.accumulate_measured(&first).expect("first window fits");
        let second = biased_window(WIRING_WINDOW + 28, WIRING_WINDOW, 0xabc);
        let before = pool.accounting();
        let refusal = pool
            .accumulate_measured(&second)
            .expect_err("a window longer than the free slots must refuse whole");
        assert_eq!(
            pool.accounting(),
            before,
            "the full refusal must not move the account"
        );
        refusal
    };
    assert_eq!(refusal, RngError::PoolFull);
    for (slot, &value) in backing.iter().enumerate().take(WIRING_WINDOW) {
        assert_eq!(
            value, slot as u64,
            "the committed window's slot {slot} must survive the refusal"
        );
    }
    for (slot, &value) in backing.iter().enumerate().skip(WIRING_WINDOW) {
        assert_eq!(
            value, 0,
            "the full refusal must write no further slot (slot {slot})"
        );
    }
    // Estimator-first precedence: an over-bound window on a full pool
    // refuses with the estimator class and touches nothing.
    let mut backing = [0u64; 4];
    let refusal = {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        pool.accumulate(1, MAX_SAMPLE_ENTROPY_BITS)
            .expect("claim in range");
        pool.accumulate(2, MAX_SAMPLE_ENTROPY_BITS)
            .expect("claim in range");
        pool.accumulate(3, MAX_SAMPLE_ENTROPY_BITS)
            .expect("claim in range");
        pool.accumulate(4, MAX_SAMPLE_ENTROPY_BITS)
            .expect("claim in range");
        let before = pool.accounting();
        let oversized = vec![0u64; MAX_ESTIMATE_WINDOW + 1];
        let refusal = pool
            .accumulate_measured(&oversized)
            .expect_err("the estimator refusal must precede the pool's own refusals");
        assert_eq!(pool.accounting(), before);
        refusal
    };
    assert_eq!(refusal, RngError::RequestTooLarge);
    assert_eq!(
        backing,
        [1, 2, 3, 4],
        "the full pool's bytes must survive untouched"
    );
    // Two-surface coexistence and mixed accounting.
    let mut backing = [0u64; WIRING_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    pool.accumulate(0x1234_5678, 8)
        .expect("the manual surface accepts a caller-asserted claim");
    pool.accumulate_measured(&window)
        .expect("the measured surface accepts the same pool");
    assert_eq!(pool.accounting().samples, WIRING_WINDOW + 1);
    assert_eq!(pool.accounting().bits, 8 + WIRING_TOTAL_BITS);
    // The zero-bit measured window: samples occupy slots, bits stay zero,
    // and the drain fails closed below the minimum.
    let mut backing = [0u64; WIRING_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    let stuck = vec![0xdead_beef_u64; WIRING_WINDOW];
    let estimate = pool
        .accumulate_measured(&stuck)
        .expect("a stuck window commits");
    assert_eq!(estimate.bits, 0, "the constant window measures zero");
    assert_eq!(pool.accounting().samples, WIRING_WINDOW);
    assert_eq!(pool.accounting().bits, 0);
    assert_eq!(
        pool.drain_seed().err(),
        Some(RngError::NotEnoughEntropy),
        "a zero-measurement must not fake a seed"
    );
    // The small-window commit: n = 2 measures zero bits, records 2 samples.
    let mut backing = [0u64; 4];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    let tiny = [u64::MAX, u64::MAX];
    let estimate = pool
        .accumulate_measured(&tiny)
        .expect("the minimum window commits");
    assert_eq!(estimate.samples, 2);
    assert_eq!(estimate.bits, 0);
    assert_eq!(pool.accounting().samples, 2);
    // Wiring determinism: the same window twice into the same pool and a
    // fresh pool bookkeeps identically.
    let mut other_backing = [0u64; 4];
    let mut other_pool = EntropyPool::new(&mut other_backing).expect("valid backing");
    let repeat = pool
        .accumulate_measured(&tiny)
        .expect("a second minimum window commits");
    assert_eq!(estimate, repeat, "the wiring must be deterministic");
    let other_estimate = other_pool
        .accumulate_measured(&tiny)
        .expect("the fresh pool commits the same");
    assert_eq!(estimate, other_estimate);
    let other_repeat = other_pool
        .accumulate_measured(&tiny)
        .expect("and the fresh pool repeats it identically");
    assert_eq!(repeat, other_repeat);
    assert_eq!(other_pool.accounting(), pool.accounting());
    // Mixed drain interplay: measured bits plus a manual claim cross the
    // minimum and drain exactly.
    let mut backing = [0u64; WIRING_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    pool.accumulate_measured(&window).expect("measured fill");
    pool.accumulate(0xfeed_face, 64).expect("manual claim");
    let drained = pool.drain_seed().expect("464 bits seed");
    assert_eq!(drained.samples_consumed, WIRING_WINDOW + 1);
    assert_eq!(drained.bits_consumed, WIRING_TOTAL_BITS + 64);
    assert_eq!(drained.bits_consumed, 464);
}

// CEP:ID: CS-c127
// CEP:WHAT: Determinism and permutation invariance: the same window measures the identical estimate twice, three permutations of the 400/1000 window measure the identical (c_max, bits) (the estimate depends only on the counts, never the order), re-named values with identical counts measure identically, distinct count shapes measure distinctly (all-distinct vs one-pair vs constant), and the estimator's output is unaffected by pool mutations between calls (the estimator is stateless over the window).
// CEP:WHY: A measurement that depended on window order, value names, or caller-side pool state would be a hidden channel into the claim — the estimate must be a pure function of the window's count structure so the kernel wiring (which owns the ring order) cannot change what is measured.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; the 1000-sample permutations run the exact count three extra times.
// CEP:EVIDENCE: cargo test -p civ-rng test_estimator_determinism_and_permutation.
#[test]
fn test_estimator_determinism_and_permutation_invariance() {
    let window = biased_window(1000, 400, 0xc0ffee);
    let first = estimate_most_common_value(&window).expect("in-domain window");
    let second = estimate_most_common_value(&window).expect("in-domain window");
    assert_eq!(first, second, "the same window must measure identically");
    // Permutation invariance: rotate, reverse, and interleave the window.
    let rotated: Vec<u64> = window[500..]
        .iter()
        .chain(window[..500].iter())
        .copied()
        .collect();
    let reversed: Vec<u64> = window.iter().rev().copied().collect();
    let interleaved: Vec<u64> = window
        .iter()
        .step_by(2)
        .chain(window.iter().skip(1).step_by(2))
        .copied()
        .collect();
    for permuted in [&rotated[..], &reversed[..], &interleaved[..]] {
        let estimate = estimate_most_common_value(permuted).expect("in-domain window");
        assert_eq!(
            estimate, first,
            "the estimate must be invariant under window permutation"
        );
    }
    // Re-named values with identical counts measure identically.
    let renamed = biased_window(1000, 400, 0x999_999);
    let estimate = estimate_most_common_value(&renamed).expect("in-domain window");
    assert_eq!(
        estimate, first,
        "the estimate must not depend on the values' names, only the counts"
    );
    // Distinct count shapes measure distinctly.
    let distinct = estimate_most_common_value(&distinct_window(100)).expect("in-domain window");
    let mut one_pair = distinct_window(100);
    one_pair[57] = one_pair[0];
    let paired = estimate_most_common_value(&one_pair).expect("in-domain window");
    let constant = estimate_most_common_value(&[0x5a5a_u64; 100][..]).expect("in-domain window");
    assert_eq!(distinct.c_max, 1);
    assert_eq!(paired.c_max, 2);
    assert_eq!(constant.c_max, 100);
    assert_ne!(distinct, paired);
    assert_ne!(paired, constant);
    // Purity: pool mutations between calls do not change the measurement.
    let mut backing = [0u64; WIRING_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    let before = estimate_most_common_value(&distinct_window(50)).expect("in-domain window");
    let tiny = [3u64, 3u64];
    pool.accumulate_measured(&tiny)
        .expect("the tiny window commits");
    pool.accumulate(0x77, 32).expect("the manual claim commits");
    let after = estimate_most_common_value(&distinct_window(50)).expect("in-domain window");
    assert_eq!(
        before, after,
        "the estimator must be stateless over the window"
    );
}
