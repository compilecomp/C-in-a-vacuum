// CEP:FILE: source/kernel/civ-rng/src/drbg.rs
// CEP:WHAT: HMAC_DRBG over SHA-256 (NIST SP 800-90A rev 1 section 10.1.2): instantiate, update, reseed, and generate over a caller-owned working state, with the security-strength and nonce minimums, the 2^19-bit per-request ceiling, the 2^48 reseed interval as typed refusals, and the resume/working-state persistence surface.
// CEP:WHY: design.md 9.4 (pre-restructure citation preserved per ticket CEP-155) requires the audited cryptographic generator for the kernel seeding path (ticket CEP-107); the mechanism is the reviewed-standard construction, its state transitions are pinned by differential known-answer values cross-checked against an independent Python transcription of SP 800-90A 10.1.2 over the Python standard library's HMAC (the model-side evidence class; no CAVP bundle is distributed with this repository), and every bound the standard states is a typed refusal rather than a silent truncation.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: instantiate and reseed refuse entropy input below SECURITY_STRENGTH_BYTES and instantiate refuses a nonce below MIN_NONCE_BYTES (RngError::SeedBelowStrength); update refuses more than MAX_PROVIDED_PARTS parts (RngError::InvalidArgument, so no provided data is ever silently dropped); generate refuses an empty output request (RngError::InvalidArgument), a request above MAX_GENERATE_BYTES (RngError::RequestTooLarge), and a reseed counter above RESEED_INTERVAL (RngError::ReseedRequired); resume refuses an unproducible counter (zero, or above MAX_RESEED_COUNTER) with RngError::InvalidArgument; every refusal leaves the state byte-identical (compute-then-commit updates, validation before mutation); the SHA-256 length arm and the counter u64-overflow arm propagate as retained defense, unreachable from the producible input domain (standards 23.7); no panic on any input.
// CEP:ASSUMES: The generate algorithm follows SP 800-90A rev 1 10.1.2.5 exactly, including step 2 (update with the additional input before the output blocks) and step 6 (the closing update passes the additional input again, not Null) — the independent Python transcription cross-check pins this reading; the reseed-interval check is the 10.1.2.5 step 1 form (refuse iff reseed_counter > 2^48, so exactly 2^48 generates succeed per seed); entropy and nonce secrecy/quality are caller-asserted (the estimator is ticket CEP-108, the hardware source is ticket CEP-109); a resumed state's V and K bytes are accepted as presented (the state carries no authenticator; integrity and secrecy of the working state are the caller's burden, matching the caller-owned-backing convention); this is a model implementation of the standard, not an independently reviewed or constant-time build (design.md 34.6/9.9 residual, ticket CEP-107 narrow record).
// CEP:COST: instantiate/reseed: 2-3 HMAC evaluations; generate: n+3 HMAC evaluations for n output blocks (n = ceil(requested/32)); state is 96 bytes; no allocation.
// CEP:EVIDENCE: differential known-answer values (instantiate state V/K, generate outputs with and without additional input, a reseed transition, and multi-block outputs) cross-checked against an independent Python transcription of SP 800-90A 10.1.2 over the Python standard library's HMAC, as exact regression asserts in source/kernel/civ-rng/tests/drbg_kdf_tests.rs (matrices CS-c119/CS-c120; no CAVP bundle is distributed with this repository and none is claimed); Kani harness CS-b56 proves the ceiling refusal and state conservation over a bounded counter domain.
// CEP:SECURITY: Threat model TM-3: the DRBG is the generator behind the seeding path, so every bound is fail-closed and every refusal is state-preserving; state bytes (K, V) are secret material in the caller's memory and never cross an interface except through the caller-owned working-state copy; unpredictability against an attacker who saw prior outputs rests on the HMAC PRF assumption plus seed secrecy — the model claims construction correctness (differential-pinned), not the PRF property, not side-channel resistance (design.md 9.9), and not an external audit (ticket CEP-107 narrow record).
//! HMAC_DRBG over SHA-256 (NIST SP 800-90A rev 1, section 10.1.2).
//!
//! The audited generator construction: instantiate, update, reseed, and
//! generate over a caller-owned working state, with the standard's bounds as
//! typed refusals and the differential known-answer vectors pinning every
//! state transition.

use crate::error::RngError;
use crate::hmac::hmac_sha256_parts;
use crate::sha256::DIGEST_LEN;

/// Security strength in bytes: SHA-256 supports 256 bits; SP 800-90A 9.1 and
/// Table 2 (section 10.1) make this the required minimum entropy input length
/// for instantiate and reseed.
pub const SECURITY_STRENGTH_BYTES: usize = DIGEST_LEN;
/// Minimum nonce length in bytes: SP 800-90A 8.6.7 option (a) requires at
/// least security_strength/2 = 128 bits.
pub const MIN_NONCE_BYTES: usize = SECURITY_STRENGTH_BYTES / 2;
/// Log2 of the per-request bit ceiling (SP 800-90A Table 2: 2^19 bits).
const MAX_GENERATE_BITS_LOG2: u32 = 19;
/// Maximum output length of one generate call in bytes: the Table 2 ceiling
/// is 2^19 BITS, so the byte bound is 2^19 / 8 = 65536 (the first
/// transcription of this constant skipped the bits-to-bytes division; the
/// round-2 review against the Table 2 reading repaired it).
pub const MAX_GENERATE_BYTES: usize = (1 << MAX_GENERATE_BITS_LOG2) / BITS_PER_BYTE;
/// Log2 of the reseed interval (SP 800-90A Table 2: 2^48 requests).
const RESEED_INTERVAL_LOG2: u32 = 48;
/// Reseed interval: 10.1.2.5 step 1 refuses a generate when reseed_counter
/// exceeds it, so exactly 2^48 generates succeed per (re)seed.
pub const RESEED_INTERVAL: u64 = 1 << RESEED_INTERVAL_LOG2;
/// Highest producible reseed counter: after the 2^48-th successful generate
/// the counter is RESEED_INTERVAL + 1, which refuses the next generate.
pub const MAX_RESEED_COUNTER: u64 = RESEED_INTERVAL + 1;
/// Bits per byte (the Table 2 bit-ceiling to byte conversion).
const BITS_PER_BYTE: usize = 8;
/// First separator byte of the update function (10.1.2.2 step 1: V || 0x00).
const UPDATE_SEPARATOR_START: [u8; 1] = [0x00];
/// Second separator byte of the update function (10.1.2.2 step 4: V || 0x01).
const UPDATE_SEPARATOR_CONT: [u8; 1] = [0x01];
/// Fixed part slots of one update call: V, the separator, then the provided
/// data slices.
const UPDATE_PART_SLOTS: usize = 6;
/// Number of fixed slots before the provided data.
const UPDATE_FIXED_PARTS: usize = 2;
/// Maximum provided-data slices of one update call: three suffice for
/// instantiate (entropy, nonce, personalization) and reseed (entropy,
/// additional input) plus generate's single slice; more is a typed refusal,
/// never a silent drop.
pub const MAX_PROVIDED_PARTS: usize = UPDATE_PART_SLOTS - UPDATE_FIXED_PARTS;
/// An empty part used to fill unused slots.
const EMPTY_PART: &[u8] = &[];

/// The caller-owned working state: V, Key (K), and the reseed counter
/// (SP 800-90A 10.1.2.1).
///
/// The state is a copy of the DRBG's internal values; [`HmacDrbg::resume`]
/// re-opens it after validating that the counter is producible. K and V are
/// secret material: the caller must protect the copy (the state carries no
/// authenticator).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrbgWorkingState {
    /// The V value (the HMAC chaining value).
    pub v: [u8; DIGEST_LEN],
    /// The Key value (the HMAC key).
    pub k: [u8; DIGEST_LEN],
    /// The reseed counter (producible range [1, MAX_RESEED_COUNTER]).
    pub reseed_counter: u64,
}

/// The HMAC_DRBG instantiation (SP 800-90A rev 1 section 10.1.2).
///
/// The struct owns the 96-byte working state; the caller owns the struct
/// (stack or its own memory — no globals, no allocation). Bounds are enforced
/// fail-closed at every entry point.
pub struct HmacDrbg {
    v: [u8; DIGEST_LEN],
    k: [u8; DIGEST_LEN],
    reseed_counter: u64,
}

impl HmacDrbg {
    /// Instantiates the DRBG (SP 800-90A 10.1.2.3): Key = 32 zero bytes,
    /// V = 32 0x01 bytes, then update(entropy || nonce ||
    /// personalization_string), then reseed_counter = 1.
    ///
    /// Refusals (both leave no state): entropy below
    /// [`SECURITY_STRENGTH_BYTES`] or nonce below [`MIN_NONCE_BYTES`] yield
    /// [`RngError::SeedBelowStrength`].
    // CEP:ID: CS-a137
    // CEP:WHAT: Validates the entropy and nonce minimums, then runs the 10.1.2.3 seed-material update (entropy || nonce || personalization string) from the zero-Key/one-V initial state and sets the reseed counter to 1.
    // CEP:WHY: The instantiate minimums are the standard's seed-strength gate (9.1 and 8.6.7); a model that seeds a DRBG below 256 claimed bits would launder a starved entropy account into the audited path, defeating the pool's fail-closed accounting (the pool's MIN_SEED_BITS = 256 matches this strength exactly).
    // CEP:STATUS: complete
    // CEP:FAILURE: RngError::SeedBelowStrength for a short entropy input or a short nonce (exact boundaries 31/32 and 15/16 bytes pinned in the CS-c120 matrix); no state exists on refusal.
    // CEP:ASSUMES: Entropy and nonce secrecy and claim honesty are caller-asserted (tickets CEP-108/109); the personalization string may be empty (10.1.2.3 note 3).
    // CEP:COST: Two or three HMAC evaluations depending on the seed material length.
    // CEP:EVIDENCE: differential instantiate known-answer values (with and without personalization string) cross-checked against the independent Python transcription, in tests/drbg_kdf_tests.rs (CS-c119).
    // CEP:SECURITY: Threat model TM-3: the minimum gates keep starved material out of the audited generator; no state bytes exist on refusal.
    pub fn instantiate(
        entropy_input: &[u8],
        nonce: &[u8],
        personalization_string: &[u8],
    ) -> Result<Self, RngError> {
        if entropy_input.len() < SECURITY_STRENGTH_BYTES {
            return Err(RngError::SeedBelowStrength);
        }
        if nonce.len() < MIN_NONCE_BYTES {
            return Err(RngError::SeedBelowStrength);
        }
        let mut drbg = HmacDrbg {
            v: [1; DIGEST_LEN],
            k: [0; DIGEST_LEN],
            reseed_counter: 0,
        };
        drbg.update(&[entropy_input, nonce, personalization_string])?;
        drbg.reseed_counter = 1;
        Ok(drbg)
    }

    /// The 10.1.2.2 update function: K = HMAC(K, V || 0x00 || data);
    /// V = HMAC(K, V); if data is non-empty, K = HMAC(K, V || 0x01 || data)
    /// and V = HMAC(K, V) again.
    ///
    /// The provided data is a slice of slices, folded in order (the callers
    /// concatenate logically without materializing the concatenation). An
    /// empty total is the standard's Null case: only the first half runs.
    /// At most [`MAX_PROVIDED_PARTS`] slices are accepted; more is a typed
    /// refusal so no seed material is ever silently dropped.
    // CEP:ID: CS-a138
    // CEP:WHAT: Runs the two-half keyed update over the V || separator || provided-data message, computing the new K and V locally and committing only on success, and refusing part counts above MAX_PROVIDED_PARTS before any work.
    // CEP:WHY: Update is the derivation heart of the mechanism (10.1.2.2 note: it also serves as the instantiate/reseed derivation function), so it is public per the ticket's "instantiate / update / generate" scope, pinned by the differential intermediate values through every caller, and transactional because a partially applied update would corrupt the chaining state.
    // CEP:STATUS: complete
    // CEP:FAILURE: RngError::InvalidArgument above MAX_PROVIDED_PARTS parts (before any mutation); propagates the SHA-256 length refusal (retained defense, standards 23.7); on any propagated refusal the state is byte-identical.
    // CEP:ASSUMES: The separator bytes and the Null-case skip are 10.1.2.2 steps 1-6 exactly; the empty total (all parts empty) is the Null case.
    // CEP:COST: Two HMAC evaluations for the Null case, three otherwise.
    // CEP:EVIDENCE: differential intermediate V and Key values after instantiate, reseed, and generate-with-additional-input from the independent Python transcription (CS-c119 matrix).
    // CEP:SECURITY: Provided data is untrusted input absorbed without inspection; the state commit is all-or-nothing.
    pub fn update(&mut self, provided_data: &[&[u8]]) -> Result<(), RngError> {
        if provided_data.len() > MAX_PROVIDED_PARTS {
            return Err(RngError::InvalidArgument);
        }
        let provided_len = total_len_checked(provided_data)?;
        let first = self.update_half(&UPDATE_SEPARATOR_START, provided_data, &self.k, &self.v)?;
        if provided_len == 0 {
            self.k = first.0;
            self.v = first.1;
            return Ok(());
        }
        let second = self.update_half(&UPDATE_SEPARATOR_CONT, provided_data, &first.0, &first.1)?;
        self.k = second.0;
        self.v = second.1;
        Ok(())
    }

    /// Reseed (SP 800-90A 10.1.2.4): update(entropy || additional_input),
    /// then reseed_counter = 1.
    ///
    /// Refusal: entropy below [`SECURITY_STRENGTH_BYTES`] yields
    /// [`RngError::SeedBelowStrength`] with the state byte-identical
    /// (validation precedes any computation).
    // CEP:ID: CS-a139
    // CEP:WHAT: Validates the entropy minimum, runs the 10.1.2.4 seed-material update (entropy || additional input), and resets the reseed counter to 1 so the seed life restarts.
    // CEP:WHY: Reseed is the standard's mechanism for restoring the seed-life after the reseed interval or on demand; the strength minimum and the exact counter reset are both 10.1.2.4 steps 1-3, and a reseed that silently kept a stale counter would void the ceiling refusal's meaning.
    // CEP:STATUS: complete
    // CEP:FAILURE: RngError::SeedBelowStrength for a short entropy input (byte-identical state; exact 31/32 boundary pinned in CS-c120); the propagated SHA-256 length arm is retained defense (standards 23.7).
    // CEP:ASSUMES: Entropy secrecy is caller-asserted; the additional input may be empty.
    // CEP:COST: Two or three HMAC evaluations.
    // CEP:EVIDENCE: differential reseed-transition known-answer values (with and without additional input at the reseed) from the independent Python transcription, in tests/drbg_kdf_tests.rs (CS-c119).
    // CEP:SECURITY: Fail-closed on short entropy; the commit is transactional.
    pub fn reseed(
        &mut self,
        entropy_input: &[u8],
        additional_input: &[u8],
    ) -> Result<(), RngError> {
        if entropy_input.len() < SECURITY_STRENGTH_BYTES {
            return Err(RngError::SeedBelowStrength);
        }
        self.update(&[entropy_input, additional_input])?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// Generate (SP 800-90A 10.1.2.5): optional additional-input update, the
    /// output blocks, then the closing update, then the counter increment.
    ///
    /// Refusals, in the checked order, each leaving the state byte-identical
    /// and writing nothing to `out`: an empty output request
    /// ([`RngError::InvalidArgument`]); a request above
    /// [`MAX_GENERATE_BYTES`] ([`RngError::RequestTooLarge`]); a reseed
    /// counter above [`RESEED_INTERVAL`] ([`RngError::ReseedRequired`]).
    // CEP:ID: CS-a140
    // CEP:WHAT: Applies the three generate gates (empty request, per-call ceiling, reseed interval), the optional additional-input update, the V-block output loop with the exact-slice leftmost truncation, the closing additional-input update, and the checked counter increment.
    // CEP:WHY: Generate is the audited output path; the three gates are the standard's Table 2 envelope and the 10.1.2.5 step 1 reseed indication, and the write loop's exact-slice copy implements leftmost(temp, requested_bits) without a temp buffer; the ceiling refusal must exist for the seed-life bound to be enforceable at all (reachable in the model through resume at MAX_RESEED_COUNTER).
    // CEP:STATUS: complete
    // CEP:FAILURE: RngError::InvalidArgument for a zero-length request, RngError::RequestTooLarge above the 2^19-bit per-call ceiling (reachable boundary 65536/65537 pinned in CS-c120), RngError::ReseedRequired when reseed_counter > RESEED_INTERVAL (reachable through resume at MAX_RESEED_COUNTER; byte-identical state, no output write); the propagated SHA-256 length arm and the u64 counter-overflow arm are retained defense, unreachable from the producible domain (standards 23.7).
    // CEP:ASSUMES: Step 2 and step 6 pass the additional input (the independent Python transcription cross-check pins this reading of 10.1.2.5); the output is the leftmost requested bytes of the block sequence; the counter check is the step 1 form (refuse iff counter exceeds the interval).
    // CEP:COST: n + 2 HMAC evaluations for n output blocks, plus two or three when an additional input is present.
    // CEP:EVIDENCE: differential generate known-answer values (with and without additional input, multi-block outputs, and the post-reseed second call) from the independent Python transcription, in tests/drbg_kdf_tests.rs (CS-c119); Kani harness CS-b56.
    // CEP:SECURITY: Threat model TM-3: no output leaves on any refusal and the state never advances on a refusal (the counter-conservation property pinned by CS-b56).
    pub fn generate(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<(), RngError> {
        if out.is_empty() {
            return Err(RngError::InvalidArgument);
        }
        if out.len() > MAX_GENERATE_BYTES {
            return Err(RngError::RequestTooLarge);
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(RngError::ReseedRequired);
        }
        if !additional_input.is_empty() {
            self.update(&[additional_input])?;
        }
        let mut filled = 0;
        while filled < out.len() {
            let block = hmac_sha256_parts(&self.k, &[&self.v])?;
            let take = core::cmp::min(DIGEST_LEN, out.len() - filled);
            out[filled..filled + take].copy_from_slice(&block[..take]);
            self.v = block;
            filled += take;
        }
        self.update(&[additional_input])?;
        self.reseed_counter = match self.reseed_counter.checked_add(1) {
            Some(counter) => counter,
            None => return Err(RngError::ReseedRequired),
        };
        Ok(())
    }

    /// Returns a copy of the working state (the persistence boundary: the
    /// kernel may save it across the boot handoff; the copy contains the
    /// secret K and V).
    // CEP:ID: CS-a141
    // CEP:WHAT: Copies V, K, and the reseed counter into the caller-owned DrbgWorkingState record.
    // CEP:WHY: The crate's caller-owned-state convention (no globals) means the boot wiring (ticket CEP-109) must be able to carry the working state through a handoff, and the matrix needs a state witness for byte-identity assertions on every refusal.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total read-only accessor.
    // CEP:ASSUMES: The caller protects the copy; the state has no authenticator, so only resume's counter validation guards it.
    // CEP:COST: O(1): a 96-byte copy.
    // CEP:EVIDENCE: The byte-identity arms of the CS-c120 matrix; Kani harness CS-b56.
    // CEP:SECURITY: K and V are secret material; this is the only interface where state bytes leave the struct, and they leave only into the caller's own memory.
    pub fn working_state(&self) -> DrbgWorkingState {
        DrbgWorkingState {
            v: self.v,
            k: self.k,
            reseed_counter: self.reseed_counter,
        }
    }

    /// Re-opens a working state (the inverse of [`working_state`]), refusing
    /// counters the state machine cannot produce: zero (instantiate and
    /// reseed set 1; generate increments) and anything above
    /// [`MAX_RESEED_COUNTER`] (the post-ceiling state refuses further
    /// generates until a reseed).
    // CEP:ID: CS-a142
    // CEP:WHAT: Validates the presented reseed counter against the producible domain [1, MAX_RESEED_COUNTER] and reconstructs the DRBG from the presented V, K, and counter.
    // CEP:WHY: Resuming is how the ceiling refusal becomes reachable from a presented state (2^48 real generates are not executable in any test budget), and the producible-counter validation is what keeps the resumed domain exactly the state machine's own domain.
    // CEP:STATUS: complete
    // CEP:FAILURE: RngError::InvalidArgument for reseed_counter == 0 or > MAX_RESEED_COUNTER (boundaries 0, 1, 2^48+1, 2^48+2, u64::MAX pinned in the CS-c120 matrix); no state exists on refusal.
    // CEP:ASSUMES: The V and K bytes are accepted as presented (secrecy and integrity are the caller's burden; the counter range check is the only validation, and it is exact over the producible domain).
    // CEP:COST: O(1): one range check and a copy.
    // CEP:EVIDENCE: The resume-validation arms of the CS-c120 matrix and the ceiling conservation proof CS-b56.
    // CEP:SECURITY: A forged-but-in-range state is accepted by design (documented): the model's threat model treats the working state as caller-held secret material, like the pool's caller-owned backing.
    pub fn resume(state: &DrbgWorkingState) -> Result<Self, RngError> {
        if state.reseed_counter == 0 || state.reseed_counter > MAX_RESEED_COUNTER {
            return Err(RngError::InvalidArgument);
        }
        Ok(HmacDrbg {
            v: state.v,
            k: state.k,
            reseed_counter: state.reseed_counter,
        })
    }

    /// The current reseed counter (read-only witness for seed-life
    /// accounting).
    // CEP:ID: CS-a143
    // CEP:WHAT: Returns the live reseed counter.
    // CEP:WHY: The seed-life accounting (how many of the 2^48 generates are spent) is a caller decision the policy layer needs to observe without mutating the generator.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total read-only accessor.
    // CEP:ASSUMES: The counter is maintained only by instantiate (1), reseed (1), and generate (+1 after success), so the value is always in [1, MAX_RESEED_COUNTER].
    // CEP:COST: O(1).
    // CEP:EVIDENCE: The counter-exactness arms of the CS-c119/CS-c120 matrices (each successful generate advances by exactly one; each refusal preserves it).
    // CEP:SECURITY: Leaks the seed-life accounting only, never K or V (design.md CIV-REQ-009).
    pub fn reseed_counter(&self) -> u64 {
        self.reseed_counter
    }

    /// One keyed-update half (10.1.2.2 steps 1-2 or 4-5 over the given
    /// separator), computing the new K and V from the given current values
    /// without committing.
    // CEP:WHAT: Computes one update half (V || separator || provided-data under the given key, then V under the new key) without committing.
    // CEP:WHY: The update function's two halves are textually identical except the separator; one shared helper keeps them from drifting, and the no-commit form is what makes update transactional.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates the HMAC layer's refusal class (retained defense); computes on copies, so no state changes on any path.
    // CEP:ASSUMES: The separator is one of the two standard bytes; provided_data fits the part slots.
    // CEP:COST: Two HMAC evaluations.
    // CEP:EVIDENCE: The differential intermediate values of the CS-c119 matrix.
    fn update_half(
        &self,
        separator: &[u8; 1],
        provided_data: &[&[u8]],
        key: &[u8; DIGEST_LEN],
        value: &[u8; DIGEST_LEN],
    ) -> Result<([u8; DIGEST_LEN], [u8; DIGEST_LEN]), RngError> {
        let mut parts: [&[u8]; UPDATE_PART_SLOTS] = [
            value, separator, EMPTY_PART, EMPTY_PART, EMPTY_PART, EMPTY_PART,
        ];
        let mut slots = UPDATE_FIXED_PARTS;
        for part in provided_data {
            parts[slots] = *part;
            slots += 1;
        }
        let new_k = hmac_sha256_parts(key, &parts[..slots])?;
        let new_v = hmac_sha256_parts(&new_k, &[value])?;
        Ok((new_k, new_v))
    }
}

/// Sums part lengths with checked arithmetic (the parts interface must never
/// wrap).
// CEP:WHAT: Computes the checked total length of the provided-data parts.
// CEP:WHY: The Null-case decision (empty or not) and the refusal honesty both need the exact total; a wrapped sum would misclassify a huge part set as empty.
// CEP:STATUS: complete
// CEP:FAILURE: Returns RngError::RequestTooLarge on usize overflow (retained defense, unreachable from materializable slices; standards 23.7).
// CEP:ASSUMES: Parts are safe-code slices.
// CEP:COST: O(parts).
// CEP:EVIDENCE: The byte-identity arms of the CS-c120 matrix.
// CEP:SECURITY: Untrusted-length inputs are accounted exactly.
fn total_len_checked(parts: &[&[u8]]) -> Result<usize, RngError> {
    let mut total: usize = 0;
    for part in parts {
        total = match total.checked_add(part.len()) {
            Some(sum) => sum,
            None => return Err(RngError::RequestTooLarge),
        };
    }
    Ok(total)
}
