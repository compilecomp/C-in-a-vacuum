// CEP:FILE: source/kernel/civ-rng/src/lib.rs
// CEP:WHAT: Crate root for the CIV entropy model (design.md 1.1.26 hardware random-number interface, design.md 9.4 entropy collector/estimator): entropy accounting pool with the measured-claim surface, the audited 800-90B 6.3.1 Most Common Value estimator (ticket CEP-108), source health tests, conditioned salt derivation, the seeding policy, and the audited cryptographic derivation path (ticket CEP-107: SHA-256 per FIPS 180-4, HMAC per FIPS 198-1/RFC 2104, HMAC_DRBG per SP 800-90A 10.1.2, and the SP 800-108 counter-mode KDF with the tag policy and salt-secrecy analysis), with the honest model boundary declared.
// CEP:WHY: The kernel needs one no_std, proof-backed unit that accounts entropy claims fail-closed, measures them with the standard's estimator instead of trusting caller assertions (ticket CEP-108), classifies stuck and biased sources, and derives per-process handle salts for the process manager (ticket CIV-3 remaining scope) so that the seeding path has no silent saturation, truncation, or weak-account seeding; design.md 9.4 mandates reviewed cryptographic implementations for the real generator, which this crate deliberately is not, so the boundary is declared here and tracked as CEP-107.
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: Every public operation returns a typed error (RngError) instead of panicking; refused operations leave state unchanged; no allocation, no I/O, no globals, no unsafe code.
// CEP:ASSUMES: On the accumulate surface entropy claims are caller-asserted upper bounds — the audited-path surface (ticket CEP-107); on the accumulate_measured surface the claim is the measured SP 800-90B 6.3.1 Most Common Value Estimate of the window itself, conservative-low in exact integer arithmetic (ticket CEP-108, landed); real hardware sample acquisition (RDRAND/RDSEED) is ticket CEP-109; kernel wiring into the process manager is ticket CEP-109. The audited cryptographic path (ticket CEP-107) has landed in this crate as model implementations of the reviewed standards, pinned by the standards' own published vectors and differential cross-checks; the external audit review and the constant-time build stay the ticket's named narrow. The audited constructions and the diffuser coexist with exact domain separation (the KDF tag table versus the fold tag), and no secrecy beyond construction correctness is claimed anywhere.
// CEP:COST: module wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-rng; cargo kani -p civ-rng; entries in verification/proof-registry.json; registry entries CS-a66..CS-a130 (the entropy model), CS-a131..CS-a144, CS-b55..CS-b57, and CS-c117..CS-c121 (the audited path), and CS-a145..CS-a147, CS-b58..CS-b60, and CS-c122..CS-c127 (the estimator).
// CEP:SECURITY: This subsystem is the seeding gate for capability handle salts (threat model TM-3) and the accounting boundary for untrusted entropy claims (threat model TM-2); every input is treated as adversarial and fails closed.
//! CIV entropy model: accounting, health testing, and salt derivation.
//!
//! This crate is the MODEL of design.md 1.1.26 (hardware random-number
//! interface) and 9.4 (entropy collector/estimator) for the kernel:
//! it accounts entropy claims, runs source health tests, and derives
//! per-process handle salts deterministically.
//!
//! # What this crate is NOT
//!
//! This crate is **not a cryptographic DRBG** and `mix64`/`derive_salt`
//! are **not a cryptographic KDF**. The mixer is an invertible avalanche
//! construction: it spreads bits and makes domain separation exact, but it
//! adds no secrecy, and the derived salt is only as strong as the seed
//! material folded into it. design.md 9.4 mandates reviewed cryptographic
//! standards and independently reviewed implementations for the real
//! generator; until that audited implementation lands, this model stands in,
//! and the gap is tracked as ticket CEP-107. No unpredictability claim is
//! made anywhere in this crate.
//!
//! # Invariants
//!
//! 1. Fail-closed accounting: an entropy claim outside
//!    `[0, MAX_SAMPLE_ENTROPY_BITS]` is refused
//!    (`RngError::InvalidEntropyClaim`); a claim that would push the pool
//!    sum above `ENTROPY_CAP_BITS` is refused (`RngError::EntropyCapExceeded`)
//!    rather than silently saturated; a full ring is refused
//!    (`RngError::PoolFull`). Every refusal leaves the pool unchanged.
//! 2. Minimum-strength seeding: `drain_seed` succeeds only when the account
//!    holds at least `MIN_SEED_BITS` claimed bits, and then consumes
//!    exactly the accumulated samples and bits, resetting the counters and
//!    the ring position; otherwise it refuses (`RngError::NotEnoughEntropy`)
//!    and changes nothing.
//! 3. Health before seeding: `RngPolicy::can_seed` is true only when the
//!    account is within the seedable range and both health tests are
//!    Healthy; any Unhealthy verdict or out-of-range account blocks
//!    seeding.
//! 4. Exact domain separation: for a fixed seed, `derive_salt` maps distinct
//!    process domains to distinct salts (the fold is a fixed value, the
//!    final stage is an xor by that fold, and `mix64` is a permutation of
//!    u64); the all-zero salt word is refused (`RngError::ZeroSalt`) because
//!    the process manager rejects zero handle salts.
//! 5. No panic on any input: every public function is total over its input
//!    domain; all addition is checked or saturating, all multiplication is
//!    the documented wrapping mixer arithmetic.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented: the entropy accounting pool over caller-provided backing
//! (with both the caller-asserted and the measured-claim surfaces), the
//! audited SP 800-90B 6.3.1 Most Common Value estimator in exact integer
//! arithmetic, the repetition-count and adaptive-proportion health test
//! families, the conditioned derivation stand-in, the audited cryptographic
//! derivation path (SHA-256, HMAC, HMAC_DRBG, and the counter-mode KDF,
//! ticket CEP-107), and the seeding policy.
//! UNDEFINED at this increment, declared here rather than silently
//! assumed: the real hardware entropy source driver feeding samples
//! (RDRAND/RDSEED and other sources, design.md 1.1.26, ticket CEP-109); the
//! external audit review of the audited-path constructions and the
//! constant-time build (ticket CEP-107's named narrow); the certified
//! 800-90B conformance build — the 6.3.1 estimator and the 4.4.1/4.4.2
//! health-test families are model ports with declared
//! operating points, not a validated 90B implementation (the residual is
//! recorded in the closed CEP-108 ledger row) — and the continuous-testing
//! policy that decides stickiness and halting (the kernel wiring scope,
//! ticket CEP-109); the kernel boot wiring that owns the pool, gates on
//! health, drains seeds, and passes derived salts to the process manager's
//! handle salt argument (ticket CEP-109, ticket CIV-3 remaining scope); and
//! any locking or SMP ordering contract (single-owner model, like the other
//! foundation crates).
//!
//! # Integration points
//!
//! - Depends on: nothing (core only).
//! - Depended on by: the kernel seeding path (future, ticket CEP-109) and,
//!   through it, `civ-proc`'s `ProcessTable::create(credentials,
//!   handle_salt)` boundary, which consumes derived salts as its
//!   `handle_salt: u64` argument.
//!
//! # Concurrency
//!
//! Single-owner model: the pool mutably borrows the caller's backing store
//! and is not `Sync`/`Send` beyond that store's autotraits. The
//! multiprocessor entropy-collection ordering contract is part of the
//! kernel wiring scope (ticket CEP-109).
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod derive;
pub mod drbg;
pub mod error;
pub mod estimate;
pub mod health;
pub mod hmac;
pub mod kdf;
pub mod policy;
pub mod pool;
pub mod sha256;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_drbg;
#[cfg(kani)]
mod proofs_estimate;
#[cfg(kani)]
mod proofs_kdf;
#[cfg(kani)]
mod proofs_sha256;

pub use derive::{derive_salt, mix64};
pub use drbg::{
    DrbgWorkingState, HmacDrbg, MAX_GENERATE_BYTES, MAX_RESEED_COUNTER, MIN_NONCE_BYTES,
    RESEED_INTERVAL, SECURITY_STRENGTH_BYTES,
};
pub use error::RngError;
pub use estimate::{
    estimate_most_common_value, most_common_value_bits, MostCommonValueEstimate,
    MAX_ESTIMATE_WINDOW, MIN_ESTIMATE_WINDOW,
};
pub use health::{AdaptiveProportionTest, HealthReason, HealthVerdict, RepetitionCountTest};
pub use hmac::{hmac_sha256_parts, MAC_LEN};
pub use kdf::{
    kdf_counter_mode, length_field_bits, COUNTER_LEN, KDF_MAX_OUTPUT_BYTES, TAG_HANDLE_SALT,
};
pub use policy::RngPolicy;
pub use pool::{EntropyPool, PoolAccounting, SeedMaterial, ENTROPY_CAP_BITS, MIN_SEED_BITS};
pub use sha256::{sha256_digest, Sha256, BLOCK_LEN, DIGEST_LEN, MAX_MESSAGE_BYTES};
