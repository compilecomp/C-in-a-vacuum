// CEP:FILE: source/kernel/civ-rng/src/derive.rs
// CEP:WHAT: The conditioned derivation surface: an invertible avalanche-style mix64 over u64 and derive_salt, a deterministic, domain-separated fold of seed material into one u64 salt.
// CEP:WHY: design.md 1.1.26/9.4 and the CIV-3 remaining scope need per-process handle salts derived from pool seed material; until the audited cryptographic KDF lands (design.md 9.4 reviewed cryptographic standards), the kernel needs a deterministic, panic-free, exactly documented stand-in whose domain separation is exact, so the derivation is honest about being a diffuser, not a DRBG.
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: Every input either derives a salt or returns a typed error (empty seed, zero word); no panic on any input; all multiplication is explicitly wrapping because that is the mixer's documented arithmetic.
// CEP:ASSUMES: This is NOT a cryptographic KDF: mix64 is invertible, so the derived salt is only as secret as the seed material folded in; the security claim is exact domain separation (distinct process domains yield distinct salts for the same seed), not unpredictability against a seeded attacker. The audited cryptographic implementation is ticket CEP-107.
// CEP:COST: mix64 is O(1) (two wrapping multiplies, three shifts, three xors); derive_salt is O(seed length) with one mix64 per word plus one final mix64.
// CEP:EVIDENCE: unit tests in source/kernel/civ-rng/tests/rng_tests.rs; Kani harness proof_derive_salt_determinism; entries in verification/proof-registry.json.
// CEP:SECURITY: Domain separation is exact: for a fixed seed, the domain-to-salt map is a bijection (xor by the fold, then the mix64 permutation), so cross-process salt collisions cannot occur by construction (threat model TM-3); the zero word is refused because the process manager rejects zero handle salts.

//! Conditioned derivation of salts from seed material.

use crate::error::RngError;

/// First-stage shift of the mix64 finalizer.
pub const MIX_SHIFT_LARGE: u32 = 30;
/// Middle-stage shift of the mix64 finalizer.
pub const MIX_SHIFT_MEDIUM: u32 = 27;
/// Final-stage shift of the mix64 finalizer.
pub const MIX_SHIFT_SMALL: u32 = 31;
/// First-stage odd multiplier of the mix64 finalizer.
pub const MIX_MULTIPLIER_FIRST: u64 = 0xbf58476d1ce4e5b9;
/// Second-stage odd multiplier of the mix64 finalizer.
pub const MIX_MULTIPLIER_SECOND: u64 = 0x94d049bb133111eb;
/// Domain-separation tag folded into the seed before the avalanche chain
/// (the fractional bits of pi; arbitrary, fixed, and named).
pub const SEED_FOLD_TAG: u64 = 0x243f6a8885a308d3;

/// The avalanche mixer: a split-mix-style finalizer over one u64.
///
/// Each stage is a bijection on u64 (xor with a right shift is invertible
/// bit by bit from the least significant end; multiplication by an odd
/// constant modulo 2^64 is invertible), so `mix64` is a permutation of u64:
/// distinct inputs map to distinct outputs. The multipliers and shifts are
/// the splitmix64 constants, named here so they are auditable and pinned by
/// the golden-value test.
// CEP:ID: CS-a87
// CEP:WHAT: Computes the invertible avalanche finalizer over one u64: xor-shift, odd multiply, xor-shift, odd multiply, xor-shift, with all constants named.
// CEP:WHY: The derivation needs a deterministic, total, bijective diffuser so domain separation is exact and provable; the splitmix64 finalizer is a widely studied avalanche construction whose invertibility makes the injectivity argument mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: none; total and panic-free over the full u64 range (wrapping multiply is the documented arithmetic, never an overflow panic).
// CEP:ASSUMES: Invertibility relies on both multipliers being odd and the shifts being below 64 (pinned by the constants and the golden-value test); this is a diffuser, not a cryptographic primitive (ticket CEP-107).
// CEP:COST: O(1): two wrapping multiplies, three shifts, three xors.
// CEP:EVIDENCE: cargo test -p civ-rng test_mix64_injective_and_avalanche, test_derive_salt_determinism_and_domain_separation; Kani harness proof_derive_salt_determinism.
// CEP:SECURITY: Being invertible, mix64 adds zero secrecy; it exists so that derived values are well spread and the domain-separation bijection is exact (Known Limitation, ticket CEP-107).
pub fn mix64(state: u64) -> u64 {
    let mut z = state;
    z ^= z >> MIX_SHIFT_LARGE;
    z = z.wrapping_mul(MIX_MULTIPLIER_FIRST);
    z ^= z >> MIX_SHIFT_MEDIUM;
    z = z.wrapping_mul(MIX_MULTIPLIER_SECOND);
    z ^= z >> MIX_SHIFT_SMALL;
    z
}

/// Derives one u64 process salt from pool seed material and a process
/// domain.
///
/// The arithmetic is exact and documented:
/// 1. `state = SEED_FOLD_TAG`;
/// 2. for each seed word `w`: `state = mix64(state ^ w)` (the avalanche
///    fold; the tag domain-separates this fold from any other use of
///    mix64);
/// 3. `salt = mix64(state ^ process_domain)`.
///
/// Domain separation is exact: for a fixed seed, the map
/// `process_domain -> salt` is a bijection (xor by the fixed fold is a
/// bijection, then mix64 is a bijection), so distinct domains yield
/// distinct salts, and exactly one domain value in 2^64 can hit the zero
/// word, which is refused with [`RngError::ZeroSalt`]. An empty seed slice
/// is refused with [`RngError::InvalidArgument`] because deriving from no
/// material would be a silent failure.
// CEP:ID: CS-a88
// CEP:WHAT: Folds the seed words through the avalanche chain (seeded by the fold tag) and mixes the process domain in at the final stage, returning the salt or a typed refusal for the empty seed or the zero word.
// CEP:WHY: The CIV-3 remaining scope: per-process handle salts must be derived deterministically from pool seed material with cross-process separation pinned exactly; the final-stage xor plus bijective mixer makes the separation a theorem, not a statistical hope.
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: Returns RngError::InvalidArgument for an empty seed slice and RngError::ZeroSalt when the derived word is zero; no state exists; no panic on any input.
// CEP:ASSUMES: The seed material's secrecy is assumed by the caller (the diffuser is invertible and adds none); the process domain is a kernel-assigned identifier, not secret; the same derivation must not be reused across purposes without a new tag (the audited KDF defines the tag policy, ticket CEP-107).
// CEP:COST: O(seed length): one mix64 per word plus one final mix64.
// CEP:EVIDENCE: cargo test -p civ-rng test_derive_salt_determinism_and_domain_separation; Kani harness proof_derive_salt_determinism.
// CEP:SECURITY: Threat model TM-3: distinct process domains cannot collide on the same salt for equal seed material by construction; the zero word is refused because the process manager rejects zero handle salts (export would be the identity).
pub fn derive_salt(pool_seed: &[u64], process_domain: u64) -> Result<u64, RngError> {
    if pool_seed.is_empty() {
        return Err(RngError::InvalidArgument);
    }
    let mut state = SEED_FOLD_TAG;
    for word in pool_seed {
        state = mix64(state ^ word);
    }
    let salt = mix64(state ^ process_domain);
    if salt == 0 {
        return Err(RngError::ZeroSalt);
    }
    Ok(salt)
}
