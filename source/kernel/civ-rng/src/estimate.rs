// CEP:FILE: source/kernel/civ-rng/src/estimate.rs
// CEP:WHAT: The audited per-sample entropy estimator: a model port of the NIST SP 800-90B (final spec) section 6.3.1 Most Common Value Estimate in exact integer arithmetic (no floats), with the (c_max, N) fixed-point core, the window front end that counts the most common value, and the typed refusal domain (empty window, singleton window, over-bound window, degenerate zero count).
// CEP:WHY: design.md 9.4 (entropy collector/estimator) and ticket CEP-108: entropy claims entering the pool were caller-asserted upper bounds, so a degraded or malicious source could inflate the seeding budget with unmeasured numbers; the estimator turns the claim into a measurement of the standard's own form, computed conservatively-low in exact arithmetic so the fixed-point rounding can only under-claim, never over-claim.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-108
// CEP:FAILURE: estimate_most_common_value refuses the empty window (RngError::InvalidArgument), the singleton window (RngError::WindowTooSmall), and windows above MAX_ESTIMATE_WINDOW (RngError::RequestTooLarge); most_common_value_bits adds the count-above-window refusal (RngError::InvalidArgument) and the degenerate zero-count refusal (RngError::InvalidEntropyClaim, the "estimate above the u64 sample width" class; reachable only from a direct c_max = 0 core call, unreachable from windows because a non-empty window's most common value occurs at least once); the internal checked-product arms return RngError::RequestTooLarge as retained defense, unreachable from the validated domain (standards 23.7); no panic on any input.
// CEP:ASSUMES: Source: NIST SP 800-90B, section 6.3.1 (Most Common Value Estimate), https://nvlpubs.nist.gov/nistpubs/SpecialPublications/nist.sp.800-90b.pdf (cited, not fetched; the PDF is blocked in this sandbox). Formula ported exactly: p_hat = c_max/N; p_tilde = min(1, p_hat + 2.576*sqrt(p_hat*(1-p_hat)/(N-1))); per-sample min-entropy H = -log2(p_tilde), bounded by the u64 sample width. The 2.576 correction is carried as the exact rational 322/125 (= 2576/1000 reduced; both equal 2.576 exactly). Exact fixed-point decomposition (integers only, derivations checked before assertion): with N <= MAX_ESTIMATE_WINDOW = 4096 and c <= N — den0 = N^2*(N-1) < 2^36, m = c*(N-c) <= N^2/4 = 2^22, t = m*den0 < 2^58 (the plan's "< 2^63" holds with margin), k = ceil_sqrt(t) <= 2^29, den = 125*N*den0 < 2^55, num = 125*c*den0 + 322*N*k < 2^55 + 2^50 < 2^56; sqrt(m/den0) = sqrt(m*den0)/den0 exactly, so rounding the sqrt UP (k) and summing exactly over the common denominator 125*N*den0 yields num/den >= p_tilde, hence the returned floor of log2(den/num) is conservative-LOW (never above the real-valued floor). The plan's "ceil division for the rational sum" step is replaced by an exact common-denominator sum (strictly finer than any ceil at the sum, same conservative direction), because every denominator stays below 2^55 in u64; this tightening is recorded here per the ticket's instruction. For c >= 1 (every window): num >= 125*den0 >= 500 > 2^8, so the returned h satisfies 2^h <= den/num < 2^47 and h <= 46 < 64: the above-width refusal is unreachable from the window surface. This is a model port of the standard's estimator, not a certified 800-90B validation build (the health-test operating points remain the declared model constants in health.rs; the conformance residual is recorded in the closed CEP-108 ledger row).
// CEP:COST: most_common_value_bits is O(1) fixed-point work (one ~32-iteration integer square root by binary search, one <= 47-iteration shift search, constant checked products); estimate_most_common_value adds the exact most-common-value count at O(N^2) comparisons (<= 16.7 million at the 4096-sample bound, a cold seeding-path cost); no allocation, no floats, no I/O.
// CEP:EVIDENCE: hand-computed exact known-answer vectors (the p_hat = 0.4 class at N = 1000/c = 400, the all-distinct, constant, and boundary classes) pinned by test_estimator_kat_exact_vectors in source/kernel/civ-rng/tests/estimate_tests.rs (matrix CS-c122); Kani harnesses CS-b58 (core classification and the conservative-low bound), CS-b59 (ceil_sqrt exactness), CS-b60 (pool wiring) in src/proofs_estimate.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: Threat model TM-2: the window contents are untrusted samples; the estimator only counts and never interprets sample values, its arithmetic is total over the validated domain, and its output is a conservative-low claim that cannot inflate the pool's seeding budget (the direction is pinned by the CS-c124 direction matrix and proven on the bounded model by CS-b58).

//! Most Common Value entropy estimator (NIST SP 800-90B, section 6.3.1).
//!
//! This is the audited estimator side of design.md 9.4: given a window of
//! raw samples, it measures the per-sample min-entropy claim the pool
//! should account, so claims stop being caller-asserted (ticket CEP-108;
//! see [`EntropyPool::accumulate_measured`](crate::pool::EntropyPool::accumulate_measured)).
//!
//! # The ported formula (exact integers, no floats)
//!
//! With `N` samples and `c_max` the occurrence count of the window's most
//! common value:
//!
//! - `p_hat = c_max / N`
//! - `p_tilde = min(1, p_hat + 2.576 * sqrt(p_hat*(1-p_hat)/(N-1)))`
//! - `H = -log2(p_tilde)`, reported as the exact floor, bounded by the u64
//!   sample width.
//!
//! Every step is exact integer arithmetic. Writing
//! `m = c*(N-c)`, `den0 = N^2*(N-1)`, so that
//! `p_hat*(1-p_hat)/(N-1) = m/den0` exactly, and
//! `sqrt(m/den0) = sqrt(m*den0)/den0` exactly:
//!
//! 1. `k = ceil_sqrt(m*den0)` — the square root rounded UP;
//! 2. `num = 125*c*den0 + 322*N*k`, `den = 125*N*den0` — the exact
//!    common-denominator sum of `c/N` and `(322/125)*k/den0` (2.576 carried
//!    as the exact rational 322/125);
//! 3. `num/den >= p_tilde` (step 1 only rounds up), so the returned bits
//!    are the largest `h` with `num * 2^h <= den` (checked right shifts),
//!    with `num >= den` clamped to 0 bits (the `min(1, .)` of the spec).
//!
//! The rounding direction is the security property: the ceil at the square
//! root can only push `p_tilde` up, so the claimed entropy can only go
//! down. The estimator never over-claims relative to the standard's
//! real-valued floor. The bound proofs for every u64 product above are in
//! the file CEP:ASSUMES line; they were re-derived (not assumed) before any
//! claim was asserted, and the KAT vectors in the CS-c122 matrix pin the
//! arithmetic end to end.

use crate::error::RngError;

/// Minimum window length the estimate is defined over: the (N-1) variance
/// denominator of the 6.3.1 correction requires at least two samples, so a
/// singleton window is a typed refusal, not a zero measurement.
pub const MIN_ESTIMATE_WINDOW: usize = 2;
/// Maximum window length the estimator accepts: the fixed-point arithmetic
/// bound. With `N <= 4096` every intermediate product stays below 2^58 and
/// both the numerator and denominator of the exact `p_tilde` upper bound
/// stay below 2^56 in u64 (derivations in the file CEP:ASSUMES line).
pub const MAX_ESTIMATE_WINDOW: usize = 4096;
/// Numerator of the 2.576 correction carried exactly: 322/125 = 2.576.
const CORRECTION_NUM: u64 = 322;
/// Denominator of the 2.576 correction carried exactly: 322/125 = 2.576.
const CORRECTION_DEN: u64 = 125;
/// Upper bound of the floor-log2 shift search: the u64 sample width. A
/// measured claim at or above this bound is a typed refusal, and the
/// derivation in the CEP:ASSUMES line bounds every window-derived estimate
/// at 46 bits, far below it.
const LOG2_SEARCH_MAX: u32 = 64;
/// Exclusive upper bound of the integer square root binary search: every
/// floor square root of a u64 is below 2^32, so the search space is
/// [0, 2^32) and no midpoint square can overflow u64
/// ((2^32 - 1)^2 = 2^64 - 2^33 + 1 < 2^64).
const SQRT_SEARCH_BOUND: u64 = 4_294_967_296;

/// The Most Common Value Estimate over one sample window.
///
/// The `bits` field is the measured per-sample min-entropy claim in bits
/// (the exact floor of `-log2(p_tilde)`); it is what
/// [`EntropyPool::accumulate_measured`](crate::pool::EntropyPool::accumulate_measured)
/// feeds the accounting pool.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MostCommonValueEstimate {
    /// Window length the estimate was computed over.
    pub samples: usize,
    /// Occurrences of the window's most common value.
    pub c_max: usize,
    /// Measured per-sample min-entropy in bits, conservative-low.
    pub bits: u8,
}

/// Computes the exact floor square root of `x` (the largest `r` with
/// `r*r <= x`) by binary search over `[0, 2^32)`.
///
/// Total over the full u64 domain: every midpoint is below 2^32, so the
/// midpoint square is at most `(2^32 - 1)^2 < 2^64` and cannot overflow.
// CEP:WHAT: Exact integer floor square root by binary search over the [0, 2^32) search space, total over the full u64 domain with no overflow path.
// CEP:WHY: The 6.3.1 correction needs sqrt(m/den0) in exact arithmetic (model discipline: no floats); the binary search keeps the proof of totality trivial (midpoints below 2^32, squares below 2^64) while staying exact.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u64 input, no panic, no overflow (the search bound proof is on SQRT_SEARCH_BOUND).
// CEP:ASSUMES: Internal helper of the estimator; the invariant is lo - 1 <= floor_sqrt(x) < hi maintained by the standard binary-search step.
// CEP:COST: O(1): exactly 32 iterations of shift, compare, and one multiply.
// CEP:EVIDENCE: Kani harness CS-b59 proves the ceiling form's exactness on the bounded model; host KAT values in matrix CS-c122 pin it end to end.
// CEP:SECURITY: Deterministic pure arithmetic; no input crosses any boundary.
fn floor_sqrt(x: u64) -> u64 {
    let mut lo: u64 = 0;
    let mut hi: u64 = SQRT_SEARCH_BOUND;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if mid * mid <= x {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo - 1
}

/// Computes the exact ceiling square root of `x` (the least `k` with
/// `k*k >= x`, and 0 for 0).
///
/// The ceiling direction is the estimator's conservative rounding: it can
/// only increase the correction term and therefore only decrease the
/// claimed entropy. Crate-visible for the Kani harness
/// (CS-b59) that pins the ceiling property directly.
// CEP:WHAT: Exact integer ceiling square root: the least k with k*k >= x, built on floor_sqrt with the perfect-square adjustment.
// CEP:WHY: Rounding the 6.3.1 square root up makes the p_tilde upper bound conservative-high and the entropy claim conservative-low, which is the direction the seeding budget depends on (an under-claim is safe, an over-claim is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u64 input (floor_sqrt is total and the adjustment is one comparison; k*k cannot overflow because floor_sqrt(x) <= 2^32 - 1 whose square is below 2^64).
// CEP:ASSUMES: Internal helper of the estimator; for x = 0 the result is 0 (the degenerate no-correction case).
// CEP:COST: O(1): the floor search plus one square and one comparison.
// CEP:EVIDENCE: Kani harness CS-b59 (k*k >= x and (k-1)^2 < x over the bounded model); host KAT pins in matrix CS-c122.
// CEP:SECURITY: Deterministic pure arithmetic; the ceiling direction is pinned by the CS-c124 direction matrix.
pub(crate) fn ceil_sqrt(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    let root = floor_sqrt(x);
    if root * root == x {
        root
    } else {
        root + 1
    }
}

/// Computes the largest `h` in `[0, 63]` with `num * 2^h <= den`, as the
/// exact floor of `log2(den/num)`, by checked right shifts (the checked
/// form avoids the u64 shift-overflow path at `h + 1 == 64`, which reads
/// as the mathematically correct 0 and caps the search).
///
/// Requires `1 <= num <= den`: the caller clamps the `min(1, .)` case
/// (`num >= den`) before calling.
// CEP:WHAT: Exact floor of log2(den/num) as the largest h with num*2^h <= den, computed with checked right shifts so no shift amount reaches the u64 panic path.
// CEP:WHY: The entropy claim is the floor of the real log2; expressing it as a shift comparison keeps the computation exact and overflow-free (num*2^h would overflow u64 long before the bound, den>>h never does).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over 1 <= num <= den; a shift of 64 yields None and reads as 0, which is exactly floor(den/2^64) for den < 2^64.
// CEP:ASSUMES: Internal helper of the estimator; the loop guard h < 64 caps the search at the u64 sample width, and the CEP:ASSUMES derivation bounds window-derived results at 46.
// CEP:COST: O(1): at most 64 iterations of one checked shift and one comparison.
// CEP:EVIDENCE: Kani harness CS-b58 uses the independent plain floor as the reference bound; host KAT pins in matrix CS-c122.
// CEP:SECURITY: Deterministic pure arithmetic; the floor (not rounding) keeps the claim conservative-low.
fn ratio_floor_log2(num: u64, den: u64) -> u32 {
    let mut h: u32 = 0;
    while h < LOG2_SEARCH_MAX {
        match den.checked_shr(h + 1) {
            Some(shifted) if shifted >= num => h += 1,
            _ => break,
        }
    }
    h
}

/// Checked product with the fixed-point domain defense arm.
///
/// Retained defense, unreachable from the validated domain (standards
/// 23.7): with `sample_count <= MAX_ESTIMATE_WINDOW` every product in the
/// estimator is bounded below 2^58 (see the file CEP:ASSUMES line), so
/// this arm never fires for validated inputs.
// CEP:WHAT: Checked u64 product mapping the (unreachable) overflow to RngError::RequestTooLarge as the arithmetic-domain defense.
// CEP:WHY: The no-panic discipline requires every arithmetic operation to have a typed failure path even where the bound proofs make it unreachable; RequestTooLarge is the construction-domain class this crate already uses for that shape.
// CEP:STATUS: complete
// CEP:FAILURE: Returns RngError::RequestTooLarge only on u64 product overflow (unreachable from the validated domain, standards 23.7).
// CEP:ASSUMES: Internal helper; bounds documented in the file CEP:ASSUMES line.
// CEP:COST: O(1).
// CEP:EVIDENCE: The bound derivation and the CS-c122 KAT matrix; the arm is asserted unreachable by construction in review.
// CEP:SECURITY: Fail-closed on the impossible overflow rather than wrapping.
fn bounded_mul(a: u64, b: u64) -> Result<u64, RngError> {
    a.checked_mul(b).ok_or(RngError::RequestTooLarge)
}

/// Checked sum with the fixed-point domain defense arm (same retained
/// defense class as [`bounded_mul`]).
// CEP:WHAT: Checked u64 sum mapping the (unreachable) overflow to RngError::RequestTooLarge.
// CEP:WHY: Same no-panic discipline as bounded_mul for the single addition in the exact common-denominator sum.
// CEP:STATUS: complete
// CEP:FAILURE: Returns RngError::RequestTooLarge only on u64 sum overflow (unreachable from the validated domain, standards 23.7).
// CEP:ASSUMES: Internal helper; the sum is bounded below 2^56.
// CEP:COST: O(1).
// CEP:EVIDENCE: The bound derivation in the file CEP:ASSUMES line.
// CEP:SECURITY: Fail-closed on the impossible overflow rather than wrapping.
fn bounded_add(a: u64, b: u64) -> Result<u64, RngError> {
    a.checked_add(b).ok_or(RngError::RequestTooLarge)
}

/// The Most Common Value Estimate fixed-point core over an explicit
/// `(c_max, sample_count)` pair: the exact conservative-low per-sample
/// min-entropy in bits.
///
/// This is the direct surface of the ported 6.3.1 arithmetic. The window
/// front end [`estimate_most_common_value`] computes `c_max` from samples
/// and calls this; the core is public so a caller that maintains its own
/// occurrence counts (a streaming counter, for example) can measure
/// without materializing a window, and so the KAT matrix can pin the
/// arithmetic directly, including the degenerate count classes a real
/// window cannot produce.
///
/// Validation order (every refusal is pure: no state exists to mutate):
/// 1. `sample_count == 0` — the empty-window class, refused
///    [`RngError::InvalidArgument`];
/// 2. `sample_count < 2` (i.e. 1) — below the 6.3.1 minimum, refused
///    [`RngError::WindowTooSmall`];
/// 3. `sample_count > 4096` — past the fixed-point arithmetic bound,
///    refused [`RngError::RequestTooLarge`];
/// 4. `c_max > sample_count` — a count above the window is structurally
///    invalid, refused [`RngError::InvalidArgument`];
/// 5. `c_max == 0` — `p_tilde` would be 0 and the entropy unbounded;
///    refused [`RngError::InvalidEntropyClaim`] (the estimate-above-the-
///    sample-width class; reachable only from a direct core call, never
///    from a window, whose most common value occurs at least once).
// CEP:ID: CS-a145
// CEP:WHAT: Computes the SP 800-90B 6.3.1 Most Common Value Estimate per-sample min-entropy floor in exact integer arithmetic over (c_max, sample_count), with the five-arm refusal domain (empty, singleton, over-bound, count-above-window, degenerate zero count) and the min(1, p_tilde) clamp.
// CEP:WHY: design.md 9.4 estimator and ticket CEP-108: the per-sample claim must be a measurement of the standard's formula, not a caller assertion; the exact fixed-point form (ceil at the square root, exact rational sum, floor at the log2) makes the rounding direction provably conservative-low so the seeding budget cannot be inflated by arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: Refuses RngError::InvalidArgument (zero count-pair sample_count or c_max above sample_count), RngError::WindowTooSmall (sample_count 1), RngError::RequestTooLarge (sample_count above MAX_ESTIMATE_WINDOW), and RngError::InvalidEntropyClaim (c_max 0, the degenerate unbounded-estimate class; unreachable from windows); the internal checked-product arms are retained defense, unreachable from the validated domain (standards 23.7); no panic on any input.
// CEP:ASSUMES: The formula and constants per the file-level CEP:ASSUMES derivation (NIST SP 800-90B 6.3.1; 2.576 = 322/125 exactly; the u64 product bounds for N <= 4096); the returned floor is the exact floor of -log2(min(1, p_tilde_upper)) and is at most the real-valued floor (conservative-low), pinned by the CS-c124 direction matrix and Kani harness CS-b58.
// CEP:COST: O(1): ~32-iteration square root, constant checked products, <= 47-iteration shift search; no allocation.
// CEP:EVIDENCE: KAT vectors (the p_hat = 0.4 class, all-distinct, constant, boundary, and degenerate counts) in test_estimator_kat_exact_vectors (matrix CS-c122); Kani harness CS-b58; registry entry CS-b58.
// CEP:SECURITY: Threat model TM-2: the inputs are untrusted counts; the conservative-low direction means the worst a malicious caller achieves is an under-claim, and every out-of-domain input fails closed.
pub fn most_common_value_bits(c_max: u64, sample_count: u64) -> Result<u8, RngError> {
    if sample_count == 0 {
        return Err(RngError::InvalidArgument);
    }
    if sample_count < MIN_ESTIMATE_WINDOW as u64 {
        return Err(RngError::WindowTooSmall);
    }
    if sample_count > MAX_ESTIMATE_WINDOW as u64 {
        return Err(RngError::RequestTooLarge);
    }
    if c_max > sample_count {
        return Err(RngError::InvalidArgument);
    }
    let n = sample_count;
    let c = c_max;
    let m = bounded_mul(c, n - c)?;
    let den0 = bounded_mul(bounded_mul(n, n)?, n - 1)?;
    let t = bounded_mul(m, den0)?;
    let k = ceil_sqrt(t);
    let num = bounded_add(
        bounded_mul(bounded_mul(c, den0)?, CORRECTION_DEN)?,
        bounded_mul(bounded_mul(n, k)?, CORRECTION_NUM)?,
    )?;
    let den = bounded_mul(bounded_mul(n, den0)?, CORRECTION_DEN)?;
    if num == 0 {
        // c_max == 0: p_tilde = 0, so -log2(p_tilde) is unbounded; the
        // degenerate estimate would claim above the u64 sample width and
        // refuses instead. Unreachable from windows (c_max >= 1 there).
        return Err(RngError::InvalidEntropyClaim);
    }
    if num >= den {
        // p_tilde >= 1 after the correction: min(1, p_tilde) = 1 and the
        // per-sample claim is zero bits (the spec's clamp).
        return Ok(0);
    }
    let h = ratio_floor_log2(num, den);
    // The shift search is capped at 63 by construction (a shift of 64
    // reads as 0 and stops the loop), and the CEP:ASSUMES derivation
    // bounds window-derived estimates at 46 bits, so the above-width
    // refusal class is the num == 0 arm above — unreachable from windows
    // (standards 23.7) — and the u8 cast is exact.
    Ok(h as u8)
}

/// Measures one window of raw samples with the Most Common Value Estimate
/// and returns the estimate (sample count, most-common-value count, and
/// the measured per-sample bits).
///
/// The count of the most common value is computed exactly by pairwise
/// comparison over the window — no sampling, no approximation, no
/// allocation — so `c_max` is a fact about the window, not a statistic
/// about a model of it. The measured `bits` are the claim
/// [`EntropyPool::accumulate_measured`](crate::pool::EntropyPool::accumulate_measured)
/// accounts; feeding them through the caller-asserted
/// [`accumulate`](crate::pool::EntropyPool::accumulate) surface instead is
/// the caller's choice, documented there as the audited-path surface.
// CEP:ID: CS-a146
// CEP:WHAT: Counts the window's most common value exactly (O(N^2) pairwise comparison, no allocation) and measures the per-sample min-entropy through the 6.3.1 fixed-point core, returning the (samples, c_max, bits) estimate record; refusal domain is the window form of the core's (empty, singleton, over-bound) arms.
// CEP:WHY: design.md 9.4 estimator wiring: the kernel's seeding path needs one call that turns a raw sample window into a measured claim; counting exactly (rather than approximating) keeps c_max a fact, and the refusal domain keeps degenerate windows out of the arithmetic entirely.
// CEP:STATUS: complete
// CEP:FAILURE: Refuses RngError::InvalidArgument (empty window), RngError::WindowTooSmall (singleton window), and RngError::RequestTooLarge (window above MAX_ESTIMATE_WINDOW); the core's degenerate zero-count and above-width arms are unreachable from this surface (a non-empty window's most common value occurs at least once; standards 23.7); no panic on any input.
// CEP:ASSUMES: The window is caller-provided raw samples (untrusted, threat model TM-2); the estimate depends only on (N, c_max), so it is invariant under window permutation (pinned by the CS-c127 matrix); sample values are counted, never interpreted.
// CEP:COST: O(N^2) comparisons for the exact count (<= 16.7 million at the 4096 bound, cold seeding-path) plus the O(1) fixed-point core; no allocation.
// CEP:EVIDENCE: KAT vectors and counting scenarios in matrices CS-c122/CS-c125; Kani harness CS-b60 (wiring); registry entry CS-b60.
// CEP:SECURITY: Threat model TM-2: adversarial windows can at worst force a low or zero measurement (fail-safe direction); no sample value crosses the interface beyond the returned counts.
pub fn estimate_most_common_value(window: &[u64]) -> Result<MostCommonValueEstimate, RngError> {
    if window.is_empty() {
        return Err(RngError::InvalidArgument);
    }
    if window.len() < MIN_ESTIMATE_WINDOW {
        return Err(RngError::WindowTooSmall);
    }
    if window.len() > MAX_ESTIMATE_WINDOW {
        return Err(RngError::RequestTooLarge);
    }
    let mut c_max: u64 = 0;
    let mut i = 0;
    while i < window.len() {
        let mut count: u64 = 0;
        let mut j = 0;
        while j < window.len() {
            if window[j] == window[i] {
                count = count.saturating_add(1);
            }
            j += 1;
        }
        if count > c_max {
            c_max = count;
        }
        i += 1;
    }
    // c_max >= 1 here (the window is non-empty and every sample counts
    // itself), so the core's degenerate zero-count and above-width arms
    // are unreachable from this surface (standards 23.7).
    let bits = most_common_value_bits(c_max, window.len() as u64)?;
    Ok(MostCommonValueEstimate {
        samples: window.len(),
        c_max: c_max as usize,
        bits,
    })
}
