// CEP:FILE: source/kernel/civ-rng/src/error.rs
// CEP:WHAT: Error enum for the entropy model covering every failure mode of its public API: claim-bound, entropy-cap, capacity, seed-minimum, backing-structure, zero-salt, estimator-window, estimator-domain, and DRBG/KDF refusals.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; one total error enum makes every entropy-accounting, health-test, estimator, and derivation failure nameable at call sites and in proofs instead of silently saturating or truncating.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants and the variant set is closed (new failure modes require a new variant plus a registry update per design.md 0.3).
// CEP:COST: O(1) construction; Display is O(message length), longest message 51 bytes (EntropyCapExceeded); no allocation.
// CEP:EVIDENCE: unit test test_error_taxonomy_and_claim_bounds in source/kernel/civ-rng/tests/rng_tests.rs; estimator refusal arms pinned by test_estimator_refusal_taxonomy_and_transactionality in tests/estimate_tests.rs (matrix CS-c123).
// CEP:SECURITY: Error variants leak no pool contents, sample values, or derived salts (design.md CIV-REQ-009); messages are fixed strings, so a caller cannot use a message as an entropy side channel.

//! Failure modes of the entropy model.

use core::fmt;

/// Every failure the entropy model can report.
///
/// No variant indicates a panic path; all are returned values. Every variant
/// is a fail-closed classification: the refused operation changes no pool,
/// health-test, or derivation state.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RngError {
    /// Argument structurally invalid: zero-length backing store, a backing
    /// store above the pool sample ceiling, an empty derivation seed, an
    /// empty estimator window (ticket CEP-108), or a most-common-value count
    /// above the estimator window length.
    InvalidArgument,
    /// The estimator window holds fewer samples than the Most Common Value
    /// Estimate requires: the (N-1) variance denominator of NIST SP 800-90B
    /// 6.3.1 needs N >= 2, so a singleton window is refused (ticket
    /// CEP-108).
    WindowTooSmall,
    /// The per-sample entropy claim exceeds 64, the bit width of one u64
    /// sample (out-of-range claim). The estimator's defense arm shares this
    /// class: a degenerate zero-count estimate would claim unbounded entropy
    /// and refuses instead (ticket CEP-108).
    InvalidEntropyClaim,
    /// Accepting the claim would push the pool-wide entropy account above
    /// [`ENTROPY_CAP_BITS`](crate::ENTROPY_CAP_BITS); refused instead of
    /// silently saturating.
    EntropyCapExceeded,
    /// The pool backing store holds no free sample slot.
    PoolFull,
    /// The pool holds fewer claimed-entropy bits than
    /// [`MIN_SEED_BITS`](crate::MIN_SEED_BITS), so no seed may be drained.
    NotEnoughEntropy,
    /// The derivation produced the all-zero salt word, which the process
    /// manager rejects for handle isolation; the caller retries with fresh
    /// seed material.
    ZeroSalt,
    /// A requested output or message length exceeds its construction's
    /// domain bound: a SHA-256 message past the 64-bit length field
    /// (ticket CEP-107), a KDF output past the SP 800-108 counter bound,
    /// a DRBG request past the SP 800-90A per-call ceiling, or an estimator
    /// window past the fixed-point arithmetic bound (ticket CEP-108).
    RequestTooLarge,
    /// The HMAC-DRBG reseed counter reached the SP 800-90A ceiling
    /// (2^48 generate calls without a reseed); generation is refused
    /// until the caller reseeds (ticket CEP-107).
    ReseedRequired,
    /// The HMAC-DRBG instantiation seed carries fewer entropy bits than
    /// the requested security strength requires (SP 800-90A 10.1.2
    /// instantiate discipline; ticket CEP-107).
    SeedBelowStrength,
}

impl fmt::Display for RngError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable entropy-model failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 51 bytes (EntropyCapExceeded); no allocation, no locks.
    // CEP:EVIDENCE: unit test test_error_taxonomy_and_claim_bounds in tests/rng_tests.rs; the estimator refusal arms in tests/estimate_tests.rs (matrix CS-c123).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            RngError::InvalidArgument => "invalid argument to entropy pool or derivation",
            RngError::WindowTooSmall => "estimator window is below the minimum sample count",
            RngError::InvalidEntropyClaim => "entropy claim exceeds the u64 sample width",
            RngError::EntropyCapExceeded => "accepting the claim would exceed the entropy cap",
            RngError::PoolFull => "entropy pool has no free sample slot",
            RngError::NotEnoughEntropy => "entropy pool holds fewer than the minimum seed bits",
            RngError::ZeroSalt => "derived salt is the zero word",
            RngError::RequestTooLarge => "requested length exceeds the construction domain bound",
            RngError::ReseedRequired => "DRBG reached the reseed ceiling; reseed before generating",
            RngError::SeedBelowStrength => "seed carries fewer bits than the requested strength",
        };
        f.write_str(message)
    }
}

impl core::error::Error for RngError {}
