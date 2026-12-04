// CEP:FILE: source/kernel/civ-rng/src/pool.rs
// CEP:WHAT: The entropy accounting pool: a fixed-capacity ring of u64 samples over a caller-provided backing store with per-sample entropy-claim validation, fail-closed cap accounting, seed draining with a minimum-bits gate, and the measured-claim surface that runs the 800-90B estimator over a window and accumulates its output (ticket CEP-108).
// CEP:WHY: design.md 1.1.26 (hardware random-number interface) and 9.4 (entropy collector, entropy estimator) require the kernel to account entropy claims exactly rather than trust them; saturating or truncating accounting would let a degraded or malicious source inflate the seeding budget, so every bound violation is a typed refusal, and the estimator wiring turns per-sample claims from caller assertions into measurements on the accumulate_measured surface.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error (RngError) instead of panicking; refused operations leave the pool byte-identical (both surfaces); no allocation, no I/O, no globals.
// CEP:ASSUMES: The caller owns the backing store and lends it mutably for the pool's lifetime (enforced by the borrow checker); on the accumulate surface entropy claims are caller-asserted upper bounds on per-sample entropy — the audited-path surface for callers that own their claim (ticket CEP-107 path); on the accumulate_measured surface the claim is the 800-90B 6.3.1 Most Common Value Estimate of the window itself (ticket CEP-108, landed in estimate.rs); a sample with a zero-bit claim still occupies a slot because the caller recorded it.
// CEP:COST: accumulate, drain_seed, and accounting are O(1); accumulate_measured adds the O(N^2) exact count of the window's most common value (cold seeding path) plus O(1) fixed-point work and O(N) slot writes; all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-rng/tests/rng_tests.rs and the estimator wiring matrices in tests/estimate_tests.rs (CS-c123/CS-c126); Kani proofs proof_entropy_accounting_total, proof_pool_drain_exactness, proof_estimate_pool_wiring; entries in verification/proof-registry.json.
// CEP:SECURITY: Claims, samples, and backing lengths are untrusted inputs (threat model TM-2); every bound is checked before any mutation, the entropy sum is capped fail-closed, the measured surface's claim is conservative-low by the estimator's arithmetic direction, and backing contents are never exposed beyond the caller's own store.

//! Entropy accounting pool.

use crate::error::RngError;
use crate::estimate::{estimate_most_common_value, MostCommonValueEstimate};

/// Maximum entropy claim allowed for one u64 sample: the sample width in bits.
pub const MAX_SAMPLE_ENTROPY_BITS: u8 = 64;
/// Pool-wide entropy accounting ceiling in bits. Accepting a claim that would
/// push the sum above this cap is a typed refusal, never a silent saturation.
pub const ENTROPY_CAP_BITS: u32 = 4096;
/// Minimum claimed-entropy bits required before a seed may be drained.
pub const MIN_SEED_BITS: u32 = 256;
/// Maximum accepted backing-store length in samples. Larger stores are
/// rejected at construction so sample counts stay bounded and the accounting
/// witness stays total.
pub const POOL_MAX_SAMPLES: usize = 1024;

/// Read-only accounting witness for one pool: sample count, claimed-entropy
/// bits, and slot capacity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PoolAccounting {
    /// Samples currently recorded in the pool.
    pub samples: usize,
    /// Sum of accepted per-sample entropy claims, in bits.
    pub bits: u32,
    /// Slot capacity of the backing store.
    pub capacity: usize,
}

/// The material a successful drain consumed: how many samples and how many
/// claimed-entropy bits left the pool.
///
/// The sample values themselves stay in the caller-owned backing store; the
/// caller folds them into seed material (for example with
/// [`derive_salt`](crate::derive_salt)) using these counts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SeedMaterial {
    /// Number of samples the drain consumed.
    pub samples_consumed: usize,
    /// Number of claimed-entropy bits the drain consumed.
    pub bits_consumed: u32,
}

/// A fixed-capacity ring of u64 samples with entropy accounting.
///
/// Samples are never inspected or conditioned here; the pool is the
/// bookkeeping model of design.md 9.4 (collector/estimator front end), so its
/// only opinions are the claim bound, the cap, the capacity, and the seed
/// minimum.
pub struct EntropyPool<'a> {
    samples: &'a mut [u64],
    next: usize,
    len: usize,
    bits: u32,
}

impl<'a> EntropyPool<'a> {
    /// Builds a pool over a caller-provided backing store.
    ///
    /// The store must be non-empty and no longer than
    /// [`POOL_MAX_SAMPLES`] samples; every other length is refused with
    /// [`RngError::InvalidArgument`]. The ring position and the accounting
    /// counters start at zero.
    // CEP:ID: CS-a81
    // CEP:WHAT: Validates the backing store (non-empty, within the sample ceiling) and returns an empty, zero-accounted pool.
    // CEP:WHY: design.md 9.4 entropy collector; the structural validation keeps sample counts bounded so later accounting witnesses cannot truncate and untrusted store sizes fail closed (threat model TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RngError::InvalidArgument for a zero-length or over-ceiling backing store; no state exists yet on failure.
    // CEP:ASSUMES: The caller owns the backing store and lends it for the pool's lifetime; contents on entry are ignored until accumulate writes them.
    // CEP:COST: O(1): two length comparisons.
    // CEP:EVIDENCE: cargo test -p civ-rng test_error_taxonomy_and_claim_bounds; Kani harness proof_entropy_accounting_total (construction arm).
    // CEP:SECURITY: An oversized store is rejected rather than partially used, so the caller cannot smuggle an unbounded accounting surface past validation.
    pub fn new(backing: &'a mut [u64]) -> Result<Self, RngError> {
        if backing.is_empty() || backing.len() > POOL_MAX_SAMPLES {
            return Err(RngError::InvalidArgument);
        }
        Ok(Self {
            samples: backing,
            next: 0,
            len: 0,
            bits: 0,
        })
    }

    /// Records one sample with its claimed entropy in bits.
    ///
    /// Validation order (each refusal leaves the pool unchanged):
    /// 1. the claim must be within `[0, MAX_SAMPLE_ENTROPY_BITS]`, else
    ///    [`RngError::InvalidEntropyClaim`];
    /// 2. the projected entropy sum must stay within
    ///    [`ENTROPY_CAP_BITS`], else [`RngError::EntropyCapExceeded`] (fail
    ///    closed, no silent saturation);
    /// 3. a slot must be free, else [`RngError::PoolFull`].
    ///
    /// A zero-bit claim is legal and still consumes a slot: the caller
    /// recorded the sample, and the pool does not second-guess the ledger.
    ///
    /// This is the caller-asserted surface: the claim is an upper bound the
    /// caller owns (the audited-path callers of ticket CEP-107, or any
    /// caller with its own measurement). The measured surface
    /// [`accumulate_measured`](Self::accumulate_measured) derives the claim
    /// from the window itself with the 800-90B estimator (ticket CEP-108);
    /// both surfaces share this single accounting path, so a measured claim
    /// and a manual claim bookkeep identically.
    // CEP:ID: CS-a82
    // CEP:WHAT: Records one sample and its entropy claim behind claim-bound, cap, and capacity validation, mutating the ring and the accounting only on acceptance.
    // CEP:WHY: design.md 9.4 entropy estimator bookkeeping; a claim above the u64 sample width, a sum above the cap, or a full ring must be a typed refusal, because a degraded source inflating the budget or a silent saturation would defeat the seeding gate (standards 66.1: silence is a defect).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RngError::InvalidEntropyClaim, EntropyCapExceeded, or PoolFull in the documented order; every refusal leaves samples, ring position, and accounting untouched.
    // CEP:ASSUMES: The claim is a caller-asserted upper bound on the sample's entropy (the measured surface is accumulate_measured, ticket CEP-108); the sample value itself is untrusted data and is stored, never interpreted.
    // CEP:COST: O(1): three checks, one store write, two counter updates.
    // CEP:EVIDENCE: cargo test -p civ-rng test_error_taxonomy_and_claim_bounds, test_entropy_cap_fail_closed, test_pool_capacity_exhaustion; Kani harness proof_entropy_accounting_total.
    // CEP:SECURITY: Checked-add arithmetic plus the cap filter mean the account can neither wrap nor silently saturate (threat model TM-2: claims are adversarial); the stored sample crosses no boundary.
    pub fn accumulate(&mut self, sample: u64, bits_claimed: u8) -> Result<(), RngError> {
        if bits_claimed > MAX_SAMPLE_ENTROPY_BITS {
            return Err(RngError::InvalidEntropyClaim);
        }
        let claim_bits = u32::from(bits_claimed);
        let accepted_bits = match self.bits.checked_add(claim_bits) {
            Some(bits) if bits <= ENTROPY_CAP_BITS => bits,
            _ => return Err(RngError::EntropyCapExceeded),
        };
        if self.len == self.samples.len() {
            return Err(RngError::PoolFull);
        }
        self.samples[self.next] = sample;
        self.next += 1;
        if self.next == self.samples.len() {
            self.next = 0;
        }
        self.len += 1;
        self.bits = accepted_bits;
        Ok(())
    }

    /// Records one window of raw samples with the entropy claim MEASURED
    /// from the window by the 800-90B 6.3.1 Most Common Value Estimate
    /// (ticket CEP-108): claims stop being caller-asserted on this path.
    ///
    /// Validation order (every refusal leaves the pool byte-identical —
    /// the whole window is committed or nothing is):
    /// 1. the estimator validates and measures the window (empty →
    ///    [`RngError::InvalidArgument`], singleton →
    ///    [`RngError::WindowTooSmall`], above the estimator bound →
    ///    [`RngError::RequestTooLarge`]); no pool state is touched;
    /// 2. the projected entropy sum (window length × measured bits) must
    ///    stay within [`ENTROPY_CAP_BITS`], else
    ///    [`RngError::EntropyCapExceeded`];
    /// 3. the whole window must fit the free slots, else
    ///    [`RngError::PoolFull`];
    /// 4. only then are the samples recorded — through the same
    ///    [`accumulate`](Self::accumulate) path as manual claims, each with
    ///    the identical measured claim, so both surfaces bookkeep
    ///    identically (the per-sample loop cannot fail after the
    ///    pre-checks; its error propagation is retained defense,
    ///    unreachable, standards 23.7).
    ///
    /// The returned [`MostCommonValueEstimate`] reports the window length,
    /// the most-common-value count, and the measured per-sample bits the
    /// pool accounted. A window measuring zero bits (constant or
    /// small-sample windows: the 2.576 correction dominates) still records
    /// every sample with a zero claim, matching the accumulate surface's
    /// zero-claim slot semantics.
    // CEP:ID: CS-a147
    // CEP:WHAT: Measures the window with the 800-90B estimator and transactionally accumulates every sample with the identical measured per-sample claim: estimator refusals precede any pool mutation, the projected cap and the whole-window capacity are pre-checked, and the commit reuses the accumulate path so the measured and caller-asserted surfaces share one accounting implementation.
    // CEP:WHY: design.md 9.4 and ticket CEP-108: the seeding budget must be fed by measurements, not assertions, and the batch write must be all-or-nothing — a partial window commit on a late refusal would corrupt the ring position, the slot count, and the bit ledger against the caller's own record of what was drained.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the estimator refusals (InvalidArgument, WindowTooSmall, RequestTooLarge) before touching pool state, then EntropyCapExceeded or PoolFull from the transactional pre-checks (cap before capacity, matching accumulate's documented order); every refusal leaves samples, ring position, accounting, and backing bytes identical; the in-loop accumulate error is retained defense, unreachable after the pre-checks (standards 23.7).
    // CEP:ASSUMES: The window is raw untrusted samples (threat model TM-2); the measured bits are conservative-low by the estimator's arithmetic direction, so the worst a malicious window achieves is under-claiming; the window length is bounded by the estimator's MAX_ESTIMATE_WINDOW so the projected-claim product (<= 4096 × 64 bits) fits u32 with the checked product as retained defense.
    // CEP:COST: O(N^2) for the estimator's exact count plus O(N) slot writes with O(1) bookkeeping per write (cold seeding path); no allocation.
    // CEP:EVIDENCE: cargo test -p civ-rng test_estimator_pool_wiring (matrix CS-c126) covering the measured-accounting exactness, the sample-order landing, the drain path after measured accumulation, both refusal classes with byte-identity, and the two-surface coexistence; Kani harness CS-b60 (proof_estimate_pool_wiring).
    // CEP:SECURITY: Threat model TM-2: a degraded or malicious source cannot inflate the budget on this surface — its claim is measured, conservative-low, and cap-gated — and every refusal is transactional so the pool never holds a partial adversarial window.
    pub fn accumulate_measured(
        &mut self,
        window: &[u64],
    ) -> Result<MostCommonValueEstimate, RngError> {
        let estimate = estimate_most_common_value(window)?;
        // Transactional pre-checks: the projected claim total and the whole
        // window's slot demand are decided before any mutation. Both
        // products are bounded by the estimator's domain (window length
        // <= 4096, bits <= 63), so the checked forms are retained defense
        // (standards 23.7).
        let claim_total = u32::from(estimate.bits)
            .checked_mul(window.len() as u32)
            .ok_or(RngError::EntropyCapExceeded)?;
        let projected = self
            .bits
            .checked_add(claim_total)
            .ok_or(RngError::EntropyCapExceeded)?;
        if projected > ENTROPY_CAP_BITS {
            return Err(RngError::EntropyCapExceeded);
        }
        if self.len + window.len() > self.samples.len() {
            return Err(RngError::PoolFull);
        }
        // Commit: every sample with the identical measured claim, through
        // the same accounting path as manual claims. After the pre-checks
        // each accumulate is provably Ok (claim in range, cap not exceeded,
        // slot free); the error propagation is retained defense
        // (standards 23.7).
        for &sample in window {
            self.accumulate(sample, estimate.bits)?;
        }
        Ok(estimate)
    }

    /// Consumes the accumulated samples and entropy, returning the consumed
    /// counts, if and only if the account holds at least
    /// [`MIN_SEED_BITS`] bits.
    ///
    /// On success the accounting counters and the ring write position reset
    /// to zero; the drained sample values remain in the caller's backing
    /// store (the caller folds them into seed material under the returned
    /// counts). On [`RngError::NotEnoughEntropy`] nothing changes.
    // CEP:ID: CS-a83
    // CEP:WHAT: Drains the pool exactly: requires the minimum seed bits, returns the consumed sample and bit counts, and resets the counters and ring position so refill starts at slot zero.
    // CEP:WHY: design.md 9.4 seeding path: a seed below the minimum strength must never leave the pool silently, and the drain must be exact so the caller's fold and the pool's ledger cannot disagree (the exactness property is pinned by Kani).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RngError::NotEnoughEntropy when fewer than MIN_SEED_BITS bits are held; state is unchanged on that refusal.
    // CEP:ASSUMES: The caller reads the drained sample values from its own backing store (values are not moved); MIN_SEED_BITS = 256 is the model's floor, revisited with the audited DRBG ticket CEP-107.
    // CEP:COST: O(1): one comparison, one struct copy, three counter resets.
    // CEP:EVIDENCE: cargo test -p civ-rng test_drain_requires_min_seed_bits, test_drain_exactness_refill_ring_reset; Kani harness proof_pool_drain_exactness.
    // CEP:SECURITY: A short account fails closed instead of seeding weak material (threat model TM-3: handle salts must not be derived from starved entropy).
    pub fn drain_seed(&mut self) -> Result<SeedMaterial, RngError> {
        if self.bits < MIN_SEED_BITS {
            return Err(RngError::NotEnoughEntropy);
        }
        let consumed = SeedMaterial {
            samples_consumed: self.len,
            bits_consumed: self.bits,
        };
        self.next = 0;
        self.len = 0;
        self.bits = 0;
        Ok(consumed)
    }

    /// Returns the current accounting witness: samples recorded, claimed
    /// entropy bits, and slot capacity.
    // CEP:ID: CS-a84
    // CEP:WHAT: Returns the read-only accounting triple (samples, bits, capacity) for policy decisions and transactionality checks.
    // CEP:WHY: design.md 9.4 seeding policy (RngPolicy::can_seed, refill_needed) must read the live account without draining it; one total witness keeps the policy pure and checkable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total read-only accessor over maintained counters.
    // CEP:ASSUMES: The witness reflects the accepted-claim ledger, not measured entropy; the invariant bits <= ENTROPY_CAP_BITS and samples <= capacity is maintained by accumulate.
    // CEP:COST: O(1): three field reads.
    // CEP:EVIDENCE: cargo test -p civ-rng accounting assertions across the matrix; Kani harnesses proof_entropy_accounting_total, proof_pool_drain_exactness.
    // CEP:SECURITY: Leaks the claim ledger and capacity only, never sample values (design.md CIV-REQ-009).
    pub fn accounting(&self) -> PoolAccounting {
        PoolAccounting {
            samples: self.len,
            bits: self.bits,
            capacity: self.samples.len(),
        }
    }
}
