// CEP:FILE: source/kernel/civ-rng/src/policy.rs
// CEP:WHAT: The seeding policy: pure predicates over the pool accounting and the health verdicts deciding when a seed may be taken and when the pool must be refilled.
// CEP:WHY: design.md 9.4 requires entropy collection to be gated on both the accounted minimum and source health before seeding; centralizing the gate in pure, total functions makes the fail-closed policy checkable in proofs and keeps every caller of the pool and the derivation on one decision rule.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: can_seed and refill_needed are total boolean predicates over their inputs; they have no failure path and mutate nothing.
// CEP:ASSUMES: The bits argument is the pool's accounted claim ledger (bounded by ENTROPY_CAP_BITS in a live pool); a bits value outside the pool's legal range is treated as forged accounting and fails closed; the verdict arguments are the latest per-observation verdicts of the two health tests.
// CEP:COST: O(1) comparisons; no allocation.
// CEP:EVIDENCE: unit test test_policy_seed_and_refill_decisions in source/kernel/civ-rng/tests/rng_tests.rs.
// CEP:SECURITY: The gate is the fail-closed authority for the seeding path (threat model TM-3): no combination of starved accounting or any Unhealthy verdict can authorize a seed.

//! Seeding policy over pool accounting and health verdicts.

use crate::health::HealthVerdict;
use crate::pool::{ENTROPY_CAP_BITS, MIN_SEED_BITS};

/// Multiplier of the minimum seed bits that defines the low-water mark.
pub const LOW_WATER_MULTIPLIER: u32 = 2;

/// Refill low-water mark in bits: an account below this needs new entropy
/// (two minimum seeds: one to spend, one to keep).
pub const LOW_WATER_BITS: u32 = MIN_SEED_BITS * LOW_WATER_MULTIPLIER;

/// The seeding and refill policy: pure predicates, no state.
pub struct RngPolicy;

impl RngPolicy {
    /// Decides whether a seed may be taken: the accounted entropy is at
    /// least [`MIN_SEED_BITS`] and at most [`ENTROPY_CAP_BITS`], and both
    /// health tests report [`HealthVerdict::Healthy`].
    ///
    /// The upper bound is deliberate: a `bits` value beyond the pool cap is
    /// not producible by a live pool, so treating it as seedable would trust
    /// forged accounting; the policy fails closed on it.
    // CEP:ID: CS-a89
    // CEP:WHAT: Returns the seedable predicate: bits within [MIN_SEED_BITS, ENTROPY_CAP_BITS] AND both health verdicts Healthy.
    // CEP:WHY: design.md 9.4 gating: seeding must require both the accounted minimum and healthy sources, and the upper bound keeps forged accounting from bypassing the gate (standards 66.1: silence is a defect).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total boolean predicate. A false return is the fail-closed decision, not an error.
    // CEP:ASSUMES: Inputs are the live pool accounting and the latest health verdicts; the predicate is pure so callers may re-evaluate it without side effects.
    // CEP:COST: O(1): two range comparisons and two verdict matches.
    // CEP:EVIDENCE: cargo test -p civ-rng test_policy_seed_and_refill_decisions (full truth table).
    // CEP:SECURITY: The single decision rule for the seeding path (threat model TM-3): starved or over-cap accounting and any Unhealthy verdict each independently block seeding.
    pub fn can_seed(bits: u32, repetition: HealthVerdict, proportion: HealthVerdict) -> bool {
        let accounted = (MIN_SEED_BITS..=ENTROPY_CAP_BITS).contains(&bits);
        let healthy = matches!(repetition, HealthVerdict::Healthy)
            && matches!(proportion, HealthVerdict::Healthy);
        accounted && healthy
    }

    /// Decides whether the pool needs refill: the accounted entropy is below
    /// [`LOW_WATER_BITS`].
    // CEP:ID: CS-a90
    // CEP:WHAT: Returns the refill predicate: accounted bits strictly below the low-water mark.
    // CEP:WHY: design.md 9.4 collection scheduling: the collector needs an explicit, pure signal for when to gather more entropy so the seeding budget never silently runs dry between drains.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total boolean predicate.
    // CEP:ASSUMES: bits is the live accounted ledger of a pool; values above the cap (not producible by a live pool) report no refill need, consistent with can_seed treating them as forged.
    // CEP:COST: O(1): one comparison.
    // CEP:EVIDENCE: cargo test -p civ-rng test_policy_seed_and_refill_decisions (boundary sweep at the low-water mark).
    // CEP:SECURITY: Pure accounting signal; leaks no sample material (design.md CIV-REQ-009).
    pub fn refill_needed(bits: u32) -> bool {
        bits < LOW_WATER_BITS
    }
}
