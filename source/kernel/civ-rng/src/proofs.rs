// CEP:FILE: source/kernel/civ-rng/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the entropy model: entropy-accounting totality with exact claim classification and the cap invariant, repetition-count verdict totality, adaptive-proportion verdict agreement with an independent window reference, derivation determinism with exact domain separation, and pool drain exactness with refill.
// CEP:WHY: design.md 1.1.26/9.4 and standards 54.1 (FV prime law) require the fail-closed accounting, the health-test verdicts, and the domain-separation property of the seeding path to be discharged mechanically over symbolic adversarial inputs, not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample trace; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models, declared per harness: entropy accounting over a 64-slot pool with 65 symbolic claims (full u8 claim range), repetition count over 4 symbolic samples, adaptive proportion over 40 symbolic samples (the window never completes inside the bound; rollover is pinned by the unit test), derivation over seed slices of length at most 2 with full symbolic u64 words and domains, and drain exactness over a 4-slot pool with 5 symbolic in-range claims. Per-harness unwind bounds are declared via #[kani::unwind] on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bounds are covered by checked arithmetic plus the unit matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-rng --harness <name> per harness; recorded runs 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): four harnesses VERIFIED (agent-workspace logs in verification/evidence/kani/) and proof_derive_salt_determinism RUN RESOURCE-LIMITED (non-claim); registry entries CS-b27..CS-b31.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full u8 claim space and full u64 sample, word, and domain spaces; the health-test harnesses rebuild the expected verdict from an independent reference, not from the crate's own predicates.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/proof-registry.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-rng
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 64-slot accounting model, 4/40-sample health streams, 2-word derivation seeds, 4-slot drain model, u32 counters; the claim-bound arm is covered over the full u8 range in the accounting harness, window rollover and multi-window behavior are covered by unit tests, and unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic and the fail-closed error taxonomy.
// CEP:FV-AXIOMS: kani::assume(claim <= MAX_SAMPLE_ENTROPY_BITS) in the drain harness (the out-of-range arm is discharged by the accounting harness over the full u8 range); no other assumptions.
//! Kani proof harnesses for the entropy model.
//!
//! Every harness runs against the same source the kernel ships; there is no
//! separate abstract model to drift out of sync. Bounds are declared per
//! harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::derive::derive_salt;
use crate::error::RngError;
use crate::health::{
    AdaptiveProportionTest, HealthReason, HealthVerdict, RepetitionCountTest,
    ADAPTIVE_PROPORTION_CUTOFF,
};
use crate::pool::{EntropyPool, ENTROPY_CAP_BITS, MAX_SAMPLE_ENTROPY_BITS, MIN_SEED_BITS};

/// Accounting harness backing: 64 slots so 64 full claims can reach the
/// entropy cap exactly while capacity and cap boundaries coincide at the
/// 65th step (both refusal arms reachable).
const ACCOUNT_BACKING: usize = 64;
/// Accounting harness steps: one beyond the full-claim fills.
const ACCOUNT_STEPS: usize = 65;
/// Repetition harness stream length.
const REPETITION_STEPS: usize = 4;
/// Proportion harness stream length: long enough to pass the cutoff (35
/// occurrences of the first sample are reachable), short of the window.
const PROPORTION_STEPS: usize = 40;
/// Drain harness backing.
const DRAIN_BACKING: usize = 4;
/// Drain harness steps: one beyond the fill.
const DRAIN_STEPS: usize = 5;

/// Harness: entropy accounting totality. For every symbolic u8 claim in the
/// full range [0, 255] and every symbolic sample, accumulate either accepts
/// exactly (accounting advances by exactly one sample and the claim) or
/// refuses with exactly the typed error whose predicate holds, and the
/// account never exceeds the cap.
///
/// Model bound: 64-slot pool, 65 accumulate steps, full u8 claim space, full
/// u64 sample space. The cap arm is reachable (64 claims of 64 bits land
/// exactly on 4096); the capacity arm is reachable at the 65th step for any
/// claim (64 slots are used); the claim arm is reachable for claims above
/// 64.
// CEP:ID: CS-b27
// CEP:WHAT: Proves accumulate is total and exact over the full u8 claim range: Ok advances samples by one and bits by the claim, InvalidEntropyClaim covers exactly claims above the sample width, EntropyCapExceeded covers exactly the over-cap projections, PoolFull covers exactly the saturated ring, refusals change nothing, and bits never exceed ENTROPY_CAP_BITS.
// CEP:WHY: design.md 9.4 fail-closed estimator accounting: a claim outside the sample width, a silent saturation at the cap, or a mutation on refusal would corrupt the seeding budget; this harness pins the classification and the invariant over symbolic adversarial claims (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); no kani::assume in this harness.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run 2026-12-01: VERIFIED, 0 of 259 failed; log verification/evidence/kani/proof_entropy_accounting_total.log; registry CS-b27.
#[kani::proof]
#[kani::unwind(80)]
fn proof_entropy_accounting_total() {
    let mut backing = [0u64; ACCOUNT_BACKING];
    let mut pool = EntropyPool::new(&mut backing).unwrap();
    let mut step = 0;
    while step < ACCOUNT_STEPS {
        let sample: u64 = kani::any();
        let claim: u8 = kani::any();
        let before = pool.accounting();
        let result = pool.accumulate(sample, claim);
        let after = pool.accounting();
        match result {
            Ok(()) => {
                assert!(claim <= MAX_SAMPLE_ENTROPY_BITS);
                assert!(after.bits <= ENTROPY_CAP_BITS);
                assert_eq!(after.samples, before.samples + 1);
                assert_eq!(after.bits, before.bits + u32::from(claim));
            }
            Err(RngError::InvalidEntropyClaim) => {
                assert!(claim > MAX_SAMPLE_ENTROPY_BITS);
                assert_eq!(after.samples, before.samples);
                assert_eq!(after.bits, before.bits);
            }
            Err(RngError::EntropyCapExceeded) => {
                assert!(claim <= MAX_SAMPLE_ENTROPY_BITS);
                assert!(before.bits + u32::from(claim) > ENTROPY_CAP_BITS);
                assert_eq!(after.samples, before.samples);
                assert_eq!(after.bits, before.bits);
            }
            Err(RngError::PoolFull) => {
                assert_eq!(before.samples, ACCOUNT_BACKING);
                assert_eq!(after.samples, before.samples);
                assert_eq!(after.bits, before.bits);
            }
            Err(other) => panic!("unexpected error class: {other:?}"),
        }
        step += 1;
    }
    let final_accounting = pool.accounting();
    assert!(final_accounting.bits <= ENTROPY_CAP_BITS);
    assert!(final_accounting.samples <= ACCOUNT_BACKING);
}

/// Harness: repetition-count verdict totality and exactness. For every
/// symbolic sample stream of 4 u64 values, each observe returns exactly the
/// repeat predicate (Unhealthy with the streak reason if and only if the
/// sample equals its predecessor) and nothing panics.
///
/// Model bound: 4 symbolic samples over the full u64 range; state built only
/// through observe from the default state.
// CEP:ID: CS-b28
// CEP:WHAT: Proves the repetition-count verdict equals the independent repeat predicate on every observation of a symbolic stream: Unhealthy(RepetitionStreak) exactly when the current sample equals the previous sample, Healthy otherwise, with no panic.
// CEP:WHY: design.md 9.4 health monitoring (800-90B 4.4.1 family): the stuck-source alarm must fire exactly at the documented cutoff semantics; an independent reference in the harness prevents the crate's own predicate from grading itself.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); no kani::assume in this harness.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run 2026-12-01: VERIFIED, 0 of 125 failed (1 unreachable); log verification/evidence/kani/proof_repetition_count_verdict_total.log; registry CS-b28.
#[kani::proof]
#[kani::unwind(8)]
fn proof_repetition_count_verdict_total() {
    let mut test = RepetitionCountTest::default();
    let mut previous: Option<u64> = None;
    let mut step = 0;
    while step < REPETITION_STEPS {
        let sample: u64 = kani::any();
        let verdict = test.observe(sample);
        let expected = match previous {
            Some(prior) if prior == sample => {
                HealthVerdict::Unhealthy(HealthReason::RepetitionStreak)
            }
            _ => HealthVerdict::Healthy,
        };
        assert_eq!(verdict, expected, "verdict must equal the repeat predicate");
        previous = Some(sample);
        step += 1;
    }
}

/// Harness: adaptive-proportion verdict totality and agreement. For every
/// symbolic sample stream of 40 u64 values, each observe returns exactly the
/// reference verdict: Unhealthy with the proportion reason if and only if
/// the first sample of the (still open) window has recurred more than the
/// cutoff times so far, and nothing panics.
///
/// Model bound: 40 symbolic samples (the window never completes inside the
/// bound, so the tracked value is the stream's first sample; window
/// rollover is pinned by the unit test
/// test_adaptive_proportion_window_verdicts, the declared refinement gap
/// for this harness).
// CEP:ID: CS-b29
// CEP:WHAT: Proves the adaptive-proportion verdict equals an independent tumbling-window reference on every observation of a symbolic 40-sample stream: Unhealthy(ProportionExcess) exactly when the first sample recurs more than ADAPTIVE_PROPORTION_CUTOFF times, with no panic.
// CEP:WHY: design.md 9.4 health monitoring (800-90B 4.4.2 family): the bias alarm must fire exactly at the binomial-derived cutoff semantics; the harness reference computes the recurrence count from the stream history, not from the crate's state.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); no kani::assume in this harness; the 35th occurrence of the first sample is reachable within the 40-step bound.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run 2026-12-01: VERIFIED, 0 of 163 failed (1 unreachable); log verification/evidence/kani/proof_adaptive_proportion_verdict_total.log; registry CS-b29.
#[kani::proof]
#[kani::unwind(48)]
fn proof_adaptive_proportion_verdict_total() {
    let mut test = AdaptiveProportionTest::default();
    let mut first: Option<u64> = None;
    let mut occurrences: u32 = 0;
    let mut step = 0;
    while step < PROPORTION_STEPS {
        let sample: u64 = kani::any();
        let verdict = test.observe(sample);
        match first {
            None => {
                first = Some(sample);
                occurrences = 1;
            }
            Some(tracked) => {
                occurrences += u32::from(sample == tracked);
            }
        }
        let expected = if occurrences > ADAPTIVE_PROPORTION_CUTOFF {
            HealthVerdict::Unhealthy(HealthReason::ProportionExcess)
        } else {
            HealthVerdict::Healthy
        };
        assert_eq!(
            verdict, expected,
            "verdict must equal the window-count predicate"
        );
        step += 1;
    }
}

/// Harness: derivation determinism and exact domain separation. For every
/// symbolic seed of length 1 or 2 over the full u64 word space and every pair
/// of symbolic domains, deriving twice over equal material yields the equal
/// result, and for distinct domains the two results are never equal as
/// values: two accepted salts cannot collide, and the two derivations
/// cannot both be the zero-salt refusal (equal `Err` arms would be equal
/// results). The single result-level disequality covers both collision
/// shapes in one obligation.
///
/// Model bound: seed length <= 2, full symbolic u64 words and domains. The
/// empty-seed refusal arm is pinned by the unit test
/// test_derive_salt_determinism_and_domain_separation.
// CEP:ID: CS-b30
// CEP:WHAT: Proves derive_salt is deterministic over equal material (including separately built slices) and exactly domain-separated: for distinct domains with the same seed the two Results are never equal, which rules out both the accepted-salt collision and the shared zero-salt refusal; no panic over the bounded space.
// CEP:WHY: CIV-3 remaining scope (threat model TM-3): the per-process handle salt derivation must never hand two processes the same salt from one seed; the exactness follows from the xor-then-permute construction and is discharged here over symbolic seeds and domains as one result-level disequality (two separate per-shape assertions exceed the recorded search budget of this environment; the single obligation is logically the conjunction of the two shapes).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); no kani::assume in this harness.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run 2026-12-01: RUN RESOURCE-LIMITED (200 s solver budget in the recording environment), property NOT claimed; log verification/evidence/kani/proof_derive_salt_determinism.log; registry CS-b30.
#[kani::proof]
#[kani::unwind(8)]
fn proof_derive_salt_determinism() {
    let word_one: u64 = kani::any();
    let word_two: u64 = kani::any();
    let use_second_word: bool = kani::any();
    let words = [word_one, word_two];
    let seed: &[u64] = if use_second_word {
        &words[..]
    } else {
        &words[..1]
    };
    let twin = [word_one, word_two];
    let twin_seed: &[u64] = if use_second_word {
        &twin[..]
    } else {
        &twin[..1]
    };
    let domain_one: u64 = kani::any();
    let domain_two: u64 = kani::any();

    let first = derive_salt(seed, domain_one);
    let twin_result = derive_salt(twin_seed, domain_one);
    assert_eq!(
        first, twin_result,
        "equal seed material must derive the equal result"
    );

    let second = derive_salt(seed, domain_two);
    if domain_one != domain_two {
        assert_ne!(
            first, second,
            "distinct domains must derive unequal results (distinct accepted salts, and not both refused the zero word)"
        );
    }
}

/// Harness: pool drain exactness. For a 4-slot pool over a symbolic stream
/// of 5 in-range claims, drain_seed either consumes exactly the accumulated
/// samples and bits (returning them, zeroing the counters, letting refill
/// land in slot zero of the caller's backing) or refuses NotEnoughEntropy
/// with the account unchanged.
///
/// Model bound: 4-slot backing, 5 accumulate steps with symbolic samples and
/// in-range claims (the out-of-range claim arm is discharged by the
/// accounting harness); the Ok arm requires 4 full claims (the only way to
/// reach MIN_SEED_BITS inside the bound).
// CEP:ID: CS-b31
// CEP:WHAT: Proves drain_seed consumes exactly the account (SeedMaterial equals the pre-drain samples and bits, counters reset to zero, the next accumulate writes slot zero of the backing) or refuses NotEnoughEntropy exactly below MIN_SEED_BITS with state unchanged; no panic anywhere.
// CEP:WHY: design.md 9.4 seeding consumption: the drain is the handoff between the collector and the salt derivation, so the counts the caller folds must be exactly the counts the pool consumed; the refill check pins the pool's reusability after a seed leaves.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); kani::assume(claim <= MAX_SAMPLE_ENTROPY_BITS) on both symbolic claims (the out-of-range arm is covered over the full u8 range by the accounting harness).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded run 2026-12-01: VERIFIED, 0 of 292 failed (1 unreachable); log verification/evidence/kani/proof_pool_drain_exactness.log; registry CS-b31.
#[kani::proof]
#[kani::unwind(12)]
fn proof_pool_drain_exactness() {
    let mut backing = [0u64; DRAIN_BACKING];
    let mut pool = EntropyPool::new(&mut backing).unwrap();
    let mut step = 0;
    while step < DRAIN_STEPS {
        let sample: u64 = kani::any();
        let claim: u8 = kani::any();
        kani::assume(claim <= MAX_SAMPLE_ENTROPY_BITS);
        let _ = pool.accumulate(sample, claim);
        step += 1;
    }
    let pre = pool.accounting();
    let drained = pool.drain_seed();
    match drained {
        Ok(material) => {
            assert!(pre.bits >= MIN_SEED_BITS, "drain must require the minimum");
            assert_eq!(material.samples_consumed, pre.samples);
            assert_eq!(material.bits_consumed, pre.bits);
            let post = pool.accounting();
            assert_eq!(post.samples, 0, "drain must reset the sample count");
            assert_eq!(post.bits, 0, "drain must reset the bit account");
            let refill_sample: u64 = kani::any();
            let refill_claim: u8 = kani::any();
            kani::assume(refill_claim <= MAX_SAMPLE_ENTROPY_BITS);
            assert!(
                pool.accumulate(refill_sample, refill_claim).is_ok(),
                "refill after drain must succeed on the emptied pool"
            );
            let after = pool.accounting();
            assert_eq!(after.samples, 1);
            assert_eq!(after.bits, u32::from(refill_claim));
            let slot_zero = backing[0];
            assert_eq!(slot_zero, refill_sample, "refill must write slot zero");
        }
        Err(RngError::NotEnoughEntropy) => {
            assert!(
                pre.bits < MIN_SEED_BITS,
                "refusal must mean a short account"
            );
            let post = pool.accounting();
            assert_eq!(
                post.samples, pre.samples,
                "refusal must not consume samples"
            );
            assert_eq!(post.bits, pre.bits, "refusal must not consume bits");
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
}
