// CEP:FILE: source/kernel/civ-rng/tests/rng_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the entropy model: claim-bound and error-taxonomy pinning, fail-closed entropy cap, capacity exhaustion, minimum-seed draining, drain exactness with ring reset and refill, repetition-count and adaptive-proportion verdicts with window rollover, derivation determinism and exact domain separation with golden vectors, mixer injectivity and avalanche, and the seeding policy truth table.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 1.1.26 and 9.4 make fail-closed entropy accounting, health classification, and domain-separated salt derivation the properties that must be pinned before the kernel seeding path trusts this model.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; the code under test is no_std and allocation-free, and the tests use only stack backings.
// CEP:COST: offline; the adaptive-proportion window test iterates a few thousand O(1) observations, everything else is constant work.
// CEP:EVIDENCE: cargo test -p civ-rng output recorded in the gate logs.
// CEP:SECURITY: Scenarios model adversarial callers: out-of-range claims, claims at and beyond the cap, saturated rings, starved accounts, repeated and biased sample streams, empty seed slices, and the derivation's zero-salt fixed point.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-rng EntropyPool, RepetitionCountTest, AdaptiveProportionTest, mix64, derive_salt, RngPolicy, RngError
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per src/proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the accounting and derivation scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-rng gate log

//! Adversarial tests for the entropy model.

use civ_rng::derive::SEED_FOLD_TAG;
use civ_rng::health::{ADAPTIVE_PROPORTION_CUTOFF, ADAPTIVE_WINDOW};
use civ_rng::policy::LOW_WATER_BITS;
use civ_rng::pool::{MAX_SAMPLE_ENTROPY_BITS, POOL_MAX_SAMPLES};
use civ_rng::{
    derive_salt, mix64, AdaptiveProportionTest, EntropyPool, HealthReason, HealthVerdict,
    RepetitionCountTest, RngError, RngPolicy, ENTROPY_CAP_BITS, MIN_SEED_BITS,
};

/// Backing size that lets the entropy cap fill while slots remain
/// (70 > 64 full-claim fills), so the cap refusal is distinguishable from
/// a capacity refusal.
const CAP_BACKING: usize = 70;
/// Number of full-width claims that exactly fill the entropy cap
/// (4096 bits / 64 bits per claim).
const CAP_FILL_CLAIMS: usize = 64;
/// Full-width claim (the u64 sample width).
const CLAIM_FULL: u8 = MAX_SAMPLE_ENTROPY_BITS;
/// Claim value above the u64 sample width.
const CLAIM_OVER_MAX: u8 = MAX_SAMPLE_ENTROPY_BITS + 1;
/// Claim one bit below full width, used for the 255-bit boundary.
const CLAIM_NEAR_FULL: u8 = MAX_SAMPLE_ENTROPY_BITS - 1;
/// Single-bit claim used to cross the minimum seed bits.
const CLAIM_ONE_BIT: u8 = 1;
/// Claim used in the capacity-exhaustion scenario.
const CLAIM_SMALL: u8 = 8;
/// A structurally oversized backing store (one above the pool ceiling).
const OVERSIZED_BACKING: usize = POOL_MAX_SAMPLES + 1;
/// Small backing for capacity exhaustion and ring-reset scenarios.
const SMALL_BACKING: usize = 4;
/// Sample values for the ring-position scenario.
const SAMPLE_A: u64 = 0xa11ce;
const SAMPLE_B: u64 = 0xb0b;
const SAMPLE_C: u64 = 0xc0a1;
const SAMPLE_D: u64 = 0xd00d;
const SAMPLE_E: u64 = 0xe1ec;
/// Golden seed word for the one-word derivation vectors.
const GOLDEN_SEED: u64 = 42;
/// Golden process domain for the one-word derivation vectors.
const GOLDEN_DOMAIN: u64 = 7;
/// Second golden domain for the domain-separation vector.
const GOLDEN_DOMAIN_TWO: u64 = 8;
/// First word of the two-word golden seed.
const LONG_SEED_WORD_ONE: u64 = 1;
/// Second word of the two-word golden seed.
const LONG_SEED_WORD_TWO: u64 = 2;
/// Domain for the two-word golden vector.
const DOMAIN_MASK: u64 = 0xffff;
/// Golden value of mix64(1); pins the mixer constants.
const GOLDEN_MIX_ONE: u64 = 6238072747940578789;
/// Golden value of mix64(u64::MAX); pins the mixer constants.
const GOLDEN_MIX_MAX: u64 = 13029008266876403067;
/// Golden value of derive_salt([42], 7); pins the fold tag and chain.
const GOLDEN_SALT: u64 = 8049586534022489354;
/// Golden value of derive_salt([42], 8); pins the domain separation.
const GOLDEN_SALT_TWO: u64 = 9804264134546148808;
/// Golden value of derive_salt([1, 2], 0xffff); pins the two-word fold.
const GOLDEN_SALT_LONG: u64 = 13322591220343569402;
/// u64 bit width for the avalanche sweep.
const U64_WIDTH: u32 = 64;
/// Avalanche lower bound: the observed minimum across the pinned bases is
/// 22; asserted with margin.
const AVALANCHE_LOW: u32 = 20;
/// Avalanche upper bound: the observed maximum across the pinned bases is
/// 44; asserted with margin.
const AVALANCHE_HIGH: u32 = 47;
/// Adaptive-proportion occurrences that stay legal (the cutoff itself).
const PROPORTION_AT_CUTOFF: u32 = ADAPTIVE_PROPORTION_CUTOFF;
/// Adaptive-proportion occurrences that trip the alarm (cutoff plus one).
const PROPORTION_OVER_CUTOFF: u32 = ADAPTIVE_PROPORTION_CUTOFF + 1;
/// Number of recurrences of a non-first value that must not trip this
/// model's first-sample tracking.
const NON_FIRST_REPEATS: u32 = 100;
/// Bits one below the minimum seed bits.
const BELOW_MIN_SEED: u32 = MIN_SEED_BITS - 1;
/// Bits one above the minimum seed bits.
const ABOVE_MIN_SEED: u32 = MIN_SEED_BITS + 1;
/// Bits one above the entropy cap (forged accounting).
const OVER_CAP: u32 = ENTROPY_CAP_BITS + 1;
/// Bits one below the low-water mark.
const BELOW_LOW_WATER: u32 = LOW_WATER_BITS - 1;
/// Sample count after the zero-claim plus full-claim pair (taxonomy
/// scenario).
const TAXONOMY_RECORDED_SAMPLES: usize = 2;
/// Ring index holding the third drained value (ring-reset scenario).
const SLOT_C_INDEX: usize = 2;
/// Ring index holding the fourth drained value (ring-reset scenario).
const SLOT_D_INDEX: usize = 3;

/// Pins the error taxonomy and the entropy-claim bounds.
// CEP:ID: CS-c62
// CEP:WHAT: Pins every RngError Display string, rejects the zero-length and over-ceiling backings, accepts claims 0 and the full width, and rejects the claim above the u64 sample width.
// CEP:WHY: Law 6 and 66.1: failure behavior must be nameable and stable; the claim bound is the first fail-closed gate of the estimator bookkeeping (design.md 9.4), and a drifted message or a silently accepted out-of-range claim would defeat every downstream accounting guarantee.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; one oversized stack backing of 1025 words.
// CEP:EVIDENCE: cargo test -p civ-rng test_error_taxonomy_and_claim_bounds.
#[test]
fn test_error_taxonomy_and_claim_bounds() {
    let mut empty: [u64; 0] = [];
    assert_eq!(
        EntropyPool::new(&mut empty).err(),
        Some(RngError::InvalidArgument),
        "zero-length backing must be refused"
    );
    let mut oversized = [0u64; OVERSIZED_BACKING];
    assert_eq!(
        EntropyPool::new(&mut oversized).err(),
        Some(RngError::InvalidArgument),
        "over-ceiling backing must be refused"
    );
    let mut backing = [0u64; SMALL_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    assert_eq!(
        pool.accumulate(SAMPLE_A, CLAIM_OVER_MAX).err(),
        Some(RngError::InvalidEntropyClaim),
        "claim above the sample width must be refused"
    );
    assert_eq!(
        pool.accounting().samples,
        0,
        "refused claim must not record a sample"
    );
    pool.accumulate(SAMPLE_A, 0)
        .expect("zero claim is in range");
    pool.accumulate(SAMPLE_B, CLAIM_FULL)
        .expect("full claim is in range");
    assert_eq!(pool.accounting().samples, TAXONOMY_RECORDED_SAMPLES);
    assert_eq!(pool.accounting().bits, u32::from(CLAIM_FULL));
    assert_eq!(
        RngError::InvalidArgument.to_string(),
        "invalid argument to entropy pool or derivation"
    );
    assert_eq!(
        RngError::InvalidEntropyClaim.to_string(),
        "entropy claim exceeds the u64 sample width"
    );
    assert_eq!(
        RngError::EntropyCapExceeded.to_string(),
        "accepting the claim would exceed the entropy cap"
    );
    assert_eq!(
        RngError::PoolFull.to_string(),
        "entropy pool has no free sample slot"
    );
    assert_eq!(
        RngError::NotEnoughEntropy.to_string(),
        "entropy pool holds fewer than the minimum seed bits"
    );
    assert_eq!(
        RngError::ZeroSalt.to_string(),
        "derived salt is the zero word"
    );
}

/// Pins the fail-closed entropy cap: the account lands exactly on the cap and
/// the next positive claim is a typed refusal, never a silent saturation.
// CEP:ID: CS-c63
// CEP:WHAT: Fills the account to exactly ENTROPY_CAP_BITS with full-width claims while slots remain, proves the next positive claim is refused with EntropyCapExceeded and the account is unchanged, and proves a zero-bit claim at the cap is accepted without moving the account (it claims no entropy).
// CEP:WHY: design.md 9.4 estimator accounting: saturating the sum silently would let a degraded source launder unbounded claims into the seeding budget; the exact-on-cap landing and unchanged-on-refusal properties are the accounting contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the backing (70 slots) is larger than the 64 full-claim fills so capacity cannot mask the cap refusal.
// CEP:COST: offline test execution; CAP_FILL_CLAIMS accumulate calls.
// CEP:EVIDENCE: cargo test -p civ-rng test_entropy_cap_fail_closed; Kani harness proof_entropy_accounting_total.
#[test]
fn test_entropy_cap_fail_closed() {
    let mut backing = [0u64; CAP_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    let mut step = 0;
    while step < CAP_FILL_CLAIMS {
        pool.accumulate(SAMPLE_A, CLAIM_FULL)
            .expect("fill claim within cap");
        step += 1;
    }
    assert_eq!(
        pool.accounting().bits,
        ENTROPY_CAP_BITS,
        "the account must land exactly on the cap"
    );
    assert_eq!(pool.accounting().samples, CAP_FILL_CLAIMS);
    assert_eq!(
        pool.accumulate(SAMPLE_A, CLAIM_FULL).err(),
        Some(RngError::EntropyCapExceeded),
        "the claim past the cap must be refused, not saturated"
    );
    let after_refusal = pool.accounting();
    assert_eq!(after_refusal.bits, ENTROPY_CAP_BITS);
    assert_eq!(
        after_refusal.samples, CAP_FILL_CLAIMS,
        "the refused claim must not record a sample"
    );
    pool.accumulate(SAMPLE_B, 0)
        .expect("a zero-bit claim claims no entropy and slots remain");
    assert_eq!(
        pool.accounting().bits,
        ENTROPY_CAP_BITS,
        "the zero-bit claim must not move the account"
    );
    assert_eq!(pool.accounting().samples, CAP_FILL_CLAIMS + 1);
    assert_eq!(
        pool.accumulate(SAMPLE_C, CLAIM_ONE_BIT).err(),
        Some(RngError::EntropyCapExceeded),
        "any positive claim past the cap must still be refused"
    );
}

/// Pins capacity exhaustion: the ring refuses when full and leaves the
/// accounting unchanged.
// CEP:ID: CS-c64
// CEP:WHAT: Fills every slot of a 4-slot backing, proves the next accumulate is refused with PoolFull, and proves the accounting witness is unchanged by the refusal.
// CEP:WHY: design.md 9.4 collector model: a full ring must fail closed with a typed error; silently overwriting the oldest sample would destroy recorded seed material without a trace.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; SMALL_BACKING accumulate calls.
// CEP:EVIDENCE: cargo test -p civ-rng test_pool_capacity_exhaustion.
#[test]
fn test_pool_capacity_exhaustion() {
    let mut backing = [0u64; SMALL_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    let mut step = 0;
    while step < SMALL_BACKING {
        pool.accumulate(step as u64, CLAIM_SMALL)
            .expect("slot must be free");
        step += 1;
    }
    let before = pool.accounting();
    assert_eq!(before.samples, SMALL_BACKING);
    assert_eq!(before.capacity, SMALL_BACKING);
    assert_eq!(before.bits, u32::from(CLAIM_SMALL) * SMALL_BACKING as u32);
    assert_eq!(
        pool.accumulate(SAMPLE_E, CLAIM_SMALL).err(),
        Some(RngError::PoolFull),
        "a full ring must refuse the sample"
    );
    assert_eq!(
        pool.accounting(),
        before,
        "the refused accumulate must change nothing"
    );
}

/// Pins the minimum-seed gate: one bit below the minimum refuses, exactly the
/// minimum drains, and the refusal changes nothing.
// CEP:ID: CS-c65
// CEP:WHAT: Proves drain_seed refuses NotEnoughEntropy on an empty pool and at MIN_SEED_BITS-1 bits, that the refusal leaves the accounting unchanged, and that the one-bit crossing reaches exactly MIN_SEED_BITS and drains.
// CEP:WHY: design.md 9.4 seeding strength: a seed below the minimum must never leave the pool; the exact boundary (one bit below versus at the minimum) is the adversarial edge of the gate.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; a handful of accumulate calls.
// CEP:EVIDENCE: cargo test -p civ-rng test_drain_requires_min_seed_bits; Kani harness proof_pool_drain_exactness.
#[test]
fn test_drain_requires_min_seed_bits() {
    let mut backing = [0u64; CAP_BACKING];
    let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
    assert_eq!(
        pool.drain_seed().err(),
        Some(RngError::NotEnoughEntropy),
        "an empty pool must refuse to drain"
    );
    pool.accumulate(SAMPLE_A, CLAIM_FULL)
        .expect("seed the pool");
    pool.accumulate(SAMPLE_B, CLAIM_FULL)
        .expect("seed the pool");
    pool.accumulate(SAMPLE_C, CLAIM_FULL)
        .expect("seed the pool");
    pool.accumulate(SAMPLE_D, CLAIM_NEAR_FULL)
        .expect("seed the pool");
    let starved = pool.accounting();
    assert_eq!(starved.bits, BELOW_MIN_SEED);
    assert_eq!(
        pool.drain_seed().err(),
        Some(RngError::NotEnoughEntropy),
        "one bit below the minimum must refuse"
    );
    assert_eq!(
        pool.accounting(),
        starved,
        "the refused drain must change nothing"
    );
    pool.accumulate(SAMPLE_A, CLAIM_ONE_BIT)
        .expect("cross the minimum");
    assert!(pool.drain_seed().is_ok(), "exactly the minimum must drain");
}

/// Pins drain exactness: the drained counts equal the account, the counters
/// and ring position reset, refill works, and the refill lands in slot zero.
// CEP:ID: CS-c66
// CEP:WHAT: Fills 4 slots of full claims, drains, asserts SeedMaterial equals the pre-drain accounting and the account zeroes, then accumulates one more sample and asserts (through the caller-owned backing after the pool borrow ends) that the refill wrote slot zero, leaving the older drained values in place.
// CEP:WHY: design.md 9.4 collector consumption: the drain must be exact so the caller's fold and the pool's ledger cannot disagree, and the ring reset is what makes the pool reusable after a seed leaves.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the backing array is read only after the pool borrow ends (the pool is scoped).
// CEP:COST: offline test execution; SMALL_BACKING accumulate calls plus one drain.
// CEP:EVIDENCE: cargo test -p civ-rng test_drain_exactness_refill_ring_reset; Kani harness proof_pool_drain_exactness.
#[test]
fn test_drain_exactness_refill_ring_reset() {
    let mut backing = [0u64; SMALL_BACKING];
    {
        let mut pool = EntropyPool::new(&mut backing).expect("valid backing");
        pool.accumulate(SAMPLE_A, CLAIM_FULL).expect("fill slot");
        pool.accumulate(SAMPLE_B, CLAIM_FULL).expect("fill slot");
        pool.accumulate(SAMPLE_C, CLAIM_FULL).expect("fill slot");
        pool.accumulate(SAMPLE_D, CLAIM_FULL).expect("fill slot");
        let pre = pool.accounting();
        let material = pool.drain_seed().expect("full account must drain");
        assert_eq!(material.samples_consumed, pre.samples);
        assert_eq!(material.bits_consumed, pre.bits);
        let post = pool.accounting();
        assert_eq!(post.samples, 0, "drain must reset the sample count");
        assert_eq!(post.bits, 0, "drain must reset the bit account");
        pool.accumulate(SAMPLE_E, CLAIM_FULL)
            .expect("refill after drain");
        let refilled = pool.accounting();
        assert_eq!(refilled.samples, 1);
        assert_eq!(refilled.bits, u32::from(CLAIM_FULL));
    }
    assert_eq!(
        backing[0], SAMPLE_E,
        "refill after drain must write slot zero"
    );
    assert_eq!(backing[1], SAMPLE_B, "older drained values stay in place");
    assert_eq!(
        backing[SLOT_C_INDEX], SAMPLE_C,
        "older drained values stay in place"
    );
    assert_eq!(
        backing[SLOT_D_INDEX], SAMPLE_D,
        "older drained values stay in place"
    );
}

/// Pins the repetition-count verdicts: the alarm is exactly the repeat
/// predicate, with observable recovery.
// CEP:ID: CS-c67
// CEP:WHAT: Feeds distinct samples (Healthy), an immediate repeat (Unhealthy with the RepetitionStreak reason), a third occurrence (still Unhealthy), and a different sample (Healthy again), proving the verdict is the run predicate, not a sticky latch.
// CEP:WHY: design.md 9.4 health monitoring (800-90B 4.4.1 family): a stuck source must alarm at the exact cutoff, and recovery must be observable so the caller's halting policy, not the test, decides stickiness.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; REPETITION_CUTOFF is 2 (run length in samples, not repeat count).
// CEP:COST: offline test execution; five O(1) observations.
// CEP:EVIDENCE: cargo test -p civ-rng test_repetition_count_verdicts; Kani harness proof_repetition_count_verdict_total.
#[test]
fn test_repetition_count_verdicts() {
    let mut test = RepetitionCountTest::default();
    assert_eq!(test.observe(SAMPLE_A), HealthVerdict::Healthy);
    assert_eq!(test.observe(SAMPLE_B), HealthVerdict::Healthy);
    assert_eq!(
        test.observe(SAMPLE_B),
        HealthVerdict::Unhealthy(HealthReason::RepetitionStreak),
        "a run of two identical samples is the cutoff"
    );
    assert_eq!(
        test.observe(SAMPLE_B),
        HealthVerdict::Unhealthy(HealthReason::RepetitionStreak),
        "the run predicate still holds on the third occurrence"
    );
    assert_eq!(
        test.observe(SAMPLE_C),
        HealthVerdict::Healthy,
        "a different sample ends the run"
    );
}

/// Pins the adaptive-proportion verdicts: the cutoff boundary, the window
/// rollover reset, and the first-sample-only tracking subset.
// CEP:ID: CS-c68
// CEP:WHAT: Proves occurrences at the cutoff stay Healthy and the occurrence past the cutoff trips Unhealthy(ProportionExcess); feeds a full window of the repeated value (alarm present through the window), then a fresh value after rollover (Healthy, the window reset); and proves a non-first value recurring 100 times does not trip this model.
// CEP:WHY: design.md 9.4 health monitoring (800-90B 4.4.2 family): the bias detector must alarm at the exact binomial-derived cutoff, the alarm must survive the window's final sample, and the reset must be observable; the first-sample-only tracking is the declared model subset the audited port revisits.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; ADAPTIVE_WINDOW is 1024 and the cutoff is 34 (the documented binomial basis lives in health.rs).
// CEP:COST: offline test execution; a few thousand O(1) observations.
// CEP:EVIDENCE: cargo test -p civ-rng test_adaptive_proportion_window_verdicts; Kani harness proof_adaptive_proportion_verdict_total.
#[test]
fn test_adaptive_proportion_window_verdicts() {
    let mut test = AdaptiveProportionTest::default();
    let mut step = 0;
    while step < PROPORTION_AT_CUTOFF {
        assert_eq!(
            test.observe(SAMPLE_A),
            HealthVerdict::Healthy,
            "occurrences at the cutoff are still legal"
        );
        step += 1;
    }
    assert_eq!(
        test.observe(SAMPLE_A),
        HealthVerdict::Unhealthy(HealthReason::ProportionExcess),
        "the occurrence past the cutoff must trip"
    );
    let mut fills = PROPORTION_OVER_CUTOFF;
    while fills < ADAPTIVE_WINDOW {
        assert_eq!(
            test.observe(SAMPLE_A),
            HealthVerdict::Unhealthy(HealthReason::ProportionExcess),
            "the alarm must hold through the window's final sample"
        );
        fills += 1;
    }
    assert_eq!(
        test.observe(SAMPLE_B),
        HealthVerdict::Healthy,
        "a fresh window must clear the alarm"
    );
    let mut first_only = AdaptiveProportionTest::default();
    assert_eq!(first_only.observe(SAMPLE_A), HealthVerdict::Healthy);
    let mut others = 0;
    while others < NON_FIRST_REPEATS {
        assert_eq!(first_only.observe(SAMPLE_B), HealthVerdict::Healthy);
        others += 1;
    }
    assert_eq!(
        first_only.observe(SAMPLE_C),
        HealthVerdict::Healthy,
        "a non-first value is not tracked in this model (declared subset)"
    );
}

/// Pins derivation determinism, exact domain separation, and the error arms,
/// with golden vectors and the zero-salt fixed point.
// CEP:ID: CS-c69
// CEP:WHAT: Proves the empty seed refuses InvalidArgument; identical arguments (including a separately built equal seed) derive the identical salt; distinct domains derive distinct salts; a two-word seed derives the golden value; the golden vectors pin the constants; and the fold's own value as the domain hits the ZeroSalt refusal (mix64(0) is 0, the derivation's fixed point).
// CEP:WHY: CIV-3 remaining scope: per-process handle salts must be deterministic (the process manager stores one salt per process) and domain-separated exactly (a leaked handle must not resolve under another process's salt); the zero-salt arm must be pinned because the process manager rejects zero handle salts.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the golden values were computed from this implementation and pin the constants against accidental change (regression pins, not external standard vectors).
// CEP:COST: offline test execution; a handful of O(seed length) derivations.
// CEP:EVIDENCE: cargo test -p civ-rng test_derive_salt_determinism_and_domain_separation; Kani harness proof_derive_salt_determinism.
#[test]
fn test_derive_salt_determinism_and_domain_separation() {
    let empty: [u64; 0] = [];
    assert_eq!(
        derive_salt(&empty, GOLDEN_DOMAIN).err(),
        Some(RngError::InvalidArgument),
        "deriving from no material is a silent failure and must refuse"
    );
    let seed = [GOLDEN_SEED];
    let twin = [GOLDEN_SEED];
    let first = derive_salt(&seed, GOLDEN_DOMAIN).expect("golden derivation");
    let second = derive_salt(&twin, GOLDEN_DOMAIN).expect("twin derivation");
    assert_eq!(first, second, "equal seeds and domains must derive equally");
    assert_eq!(first, GOLDEN_SALT, "golden vector pins the fold constants");
    let other_domain = derive_salt(&seed, GOLDEN_DOMAIN_TWO).expect("second domain");
    assert_eq!(other_domain, GOLDEN_SALT_TWO);
    assert_ne!(
        first, other_domain,
        "distinct domains must derive distinct salts"
    );
    let long_seed = [LONG_SEED_WORD_ONE, LONG_SEED_WORD_TWO];
    let long_salt = derive_salt(&long_seed, DOMAIN_MASK).expect("two-word seed");
    assert_eq!(long_salt, GOLDEN_SALT_LONG);
    let fold = mix64(SEED_FOLD_TAG ^ GOLDEN_SEED);
    assert_eq!(
        derive_salt(&seed, fold).err(),
        Some(RngError::ZeroSalt),
        "the fold value as domain is the zero-salt fixed point (mix64(0) = 0)"
    );
    assert_eq!(mix64(0), 0, "zero is the mixer's fixed point");
    assert_eq!(mix64(1), GOLDEN_MIX_ONE, "golden vector pins the constants");
    assert_eq!(
        mix64(u64::MAX),
        GOLDEN_MIX_MAX,
        "golden vector pins the constants"
    );
}

/// Pins the mixer: an injectivity spot matrix and the avalanche spread of
/// single-bit input flips.
// CEP:ID: CS-c70
// CEP:WHAT: Proves distinct adversarial input pairs (adjacent words, the all-ones word, the fold tag) map to distinct outputs, and that every single-bit flip of the pinned bases changes the output with a Hamming distance inside the observed avalanche bounds.
// CEP:WHY: The derivation's exact domain separation rests on mix64 being a permutation; the spot matrix pins that claim at the adversarial edges, and the avalanche sweep pins the "well spread" property the diffuser exists for.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the avalanche bounds (20..47) carry margin around the observed 22..44 range and assert the property, not bit-exact constants.
// CEP:COST: offline test execution; three bases times 64 single-bit flips.
// CEP:EVIDENCE: cargo test -p civ-rng test_mix64_injective_and_avalanche.
#[test]
fn test_mix64_injective_and_avalanche() {
    assert_ne!(mix64(0), mix64(1), "injectivity spot: adjacent words");
    assert_ne!(
        mix64(SAMPLE_A),
        mix64(SAMPLE_A ^ 1),
        "injectivity spot: one-bit-different words"
    );
    assert_ne!(
        mix64(0),
        mix64(u64::MAX),
        "injectivity spot: zero against all ones"
    );
    assert_ne!(
        mix64(SEED_FOLD_TAG),
        mix64(SEED_FOLD_TAG ^ 1),
        "injectivity spot: the fold tag pair"
    );
    let bases = [0u64, SAMPLE_A, u64::MAX];
    for base in bases {
        let mut bit = 0;
        while bit < U64_WIDTH {
            let flipped = base ^ (1u64 << bit);
            let distance = (mix64(flipped) ^ mix64(base)).count_ones();
            assert!(
                distance >= AVALANCHE_LOW,
                "avalanche low bound at bit {bit}"
            );
            assert!(
                distance <= AVALANCHE_HIGH,
                "avalanche high bound at bit {bit}"
            );
            bit += 1;
        }
    }
}

/// Pins the seeding policy truth table and the refill boundary.
// CEP:ID: CS-c71
// CEP:WHAT: Sweeps can_seed across the minimum boundary (255/256), above the minimum, the cap ceiling (4096/4097), and both Unhealthy verdicts, proving each independently blocks seeding; and sweeps refill_needed across the low-water boundary (511/512) plus the extremes.
// CEP:WHY: design.md 9.4 gating: the policy is the single fail-closed authority for the seeding path, so every input class that must block (starved, forged over-cap, repetition-unhealthy, proportion-unhealthy) needs a pinned arm.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
// CEP:ASSUMES: Host test target; the bits values are pool accounting witnesses (over-cap values are not producible by a live pool and model forged accounting).
// CEP:COST: offline test execution; a constant number of predicate calls.
// CEP:EVIDENCE: cargo test -p civ-rng test_policy_seed_and_refill_decisions.
#[test]
fn test_policy_seed_and_refill_decisions() {
    let repetition_alarm = HealthVerdict::Unhealthy(HealthReason::RepetitionStreak);
    let proportion_alarm = HealthVerdict::Unhealthy(HealthReason::ProportionExcess);
    assert!(!RngPolicy::can_seed(
        BELOW_MIN_SEED,
        HealthVerdict::Healthy,
        HealthVerdict::Healthy
    ));
    assert!(RngPolicy::can_seed(
        MIN_SEED_BITS,
        HealthVerdict::Healthy,
        HealthVerdict::Healthy
    ));
    assert!(RngPolicy::can_seed(
        ABOVE_MIN_SEED,
        HealthVerdict::Healthy,
        HealthVerdict::Healthy
    ));
    assert!(RngPolicy::can_seed(
        ENTROPY_CAP_BITS,
        HealthVerdict::Healthy,
        HealthVerdict::Healthy
    ));
    assert!(
        !RngPolicy::can_seed(OVER_CAP, HealthVerdict::Healthy, HealthVerdict::Healthy),
        "forged over-cap accounting must block seeding"
    );
    assert!(!RngPolicy::can_seed(
        MIN_SEED_BITS,
        repetition_alarm,
        HealthVerdict::Healthy
    ));
    assert!(!RngPolicy::can_seed(
        MIN_SEED_BITS,
        HealthVerdict::Healthy,
        proportion_alarm
    ));
    assert!(!RngPolicy::can_seed(
        MIN_SEED_BITS,
        repetition_alarm,
        proportion_alarm
    ));
    assert!(RngPolicy::refill_needed(0));
    assert!(RngPolicy::refill_needed(BELOW_LOW_WATER));
    assert!(!RngPolicy::refill_needed(LOW_WATER_BITS));
    assert!(!RngPolicy::refill_needed(ENTROPY_CAP_BITS));
}
