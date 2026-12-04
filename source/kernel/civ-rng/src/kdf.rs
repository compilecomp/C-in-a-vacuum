// CEP:FILE: source/kernel/civ-rng/src/kdf.rs
// CEP:WHAT: The key-derivation function in counter mode (NIST SP 800-108 section 5.1, PRF = HMAC-SHA-256) with the crate's tag policy table, the output-length domain bound as a typed refusal, and the salt-secrecy analysis for the audited derivation path.
// CEP:WHY: design.md 9.4 (pre-restructure citation preserved per ticket CEP-155) requires the audited derivation path (ticket CEP-107) to be a reviewed-standard construction with an explicit purpose-separation policy; the SP 800-108 counter mode over the RFC 4231-pinned HMAC is that construction, and the tag policy is the mechanism the crate's derive.rs documentation promised ("the audited KDF defines the tag policy, ticket CEP-107").
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: kdf_counter_mode refuses an empty key, an empty tag, or an empty output request (RngError::InvalidArgument) and an output whose bit length does not fit the 32-bit [L]2 field (RngError::RequestTooLarge, the REACHABLE L-domain bound: out.len() above 536870911 bytes; the iteration ceiling behind it is retained defense, unreachable from the L bound); every refusal leaves the output buffer untouched (validation precedes any PRF call); the SHA-256 length arm propagates as retained defense (standards 23.7); no panic on any input.
// CEP:ASSUMES: The KDF specification fixed per SP 800-108 5.1: r = 32 bits (the counter is the 4-byte big-endian iteration index), [L]2 is the 4-byte big-endian output length in bits, and the fixed input data is tag || 0x00 || context || [L]2 (the order the 5.1 construction states); the tag policy (below) is a caller contract the type cannot enforce — the table in this module is the authority, the empty tag is the only typed refusal, and ad-hoc tags are confined to the test matrix; the counter-mode iteration ceiling n <= 2^32-1 follows SP 800-108 section 4 prerequisites with r = 32; this is a model implementation of the standard, not an independently reviewed or constant-time build (design.md 34.6/9.9 residual, ticket CEP-107 narrow record).
// CEP:COST: O(n) HMAC evaluations for n = ceil(output length / 32); no allocation, no temp buffer (blocks stream into the caller's output slice).
// CEP:EVIDENCE: differential known-answer values cross-checked against an independent Python transcription of SP 800-108 5.1 over the Python standard library's HMAC (the model-side evidence class; SP 800-108 itself publishes no worked vectors for this layout) in source/kernel/civ-rng/tests/drbg_kdf_tests.rs (matrix CS-c121); the HMAC layer beneath is pinned by the RFC 4231 vectors (CS-c118); Kani harness CS-b57 proves the write-exactness over a symbolic length domain.
// CEP:SECURITY: Threat model TM-3: derived keying material is only as secret as the KDF key and the PRF assumption (see the module-level salt-secrecy analysis: the model claims construction correctness, not secrecy); the length-domain bound is fail-closed; no key or tag bytes cross any interface beyond the derived output.
//! Key derivation in counter mode (NIST SP 800-108, section 5.1) over
//! HMAC-SHA-256, with the crate's tag policy.
//!
//! # Tag policy (ticket CEP-107)
//!
//! Every derivation purpose carries exactly one fixed, versioned tag from
//! this module's tag table. Tags are byte strings chosen by this crate, are
//! globally distinct across purposes, are never reused or recycled, and a
//! new derivation purpose is a new table entry plus a registry update (the
//! design.md 0.3 closed-set discipline). The tag table is the authority:
//! the KDF's input domain admits any non-empty tag (the typed refusal is
//! the empty tag), so using a non-table tag is a caller contract violation,
//! and the test matrix is the only sanctioned user of ad-hoc tags. Cross-
//! construction tag sharing is forbidden: [`SEED_FOLD_TAG`]
//! (crate::derive::SEED_FOLD_TAG, the diffuser's domain separator) is not a
//! KDF tag — the two constructions never share separators, so a fold-tag
//! derivation and a KDF derivation can never be confused for each other.
//!
//! # Salt-secrecy analysis (the honest model boundary)
//!
//! What IS claimed: the construction is the reviewed standard's (SP 800-108
//! counter mode over HMAC-SHA-256; FIPS 198-1; FIPS 180-4), and its
//! correctness is pinned by known-answer and differential evidence
//! (model-side evidence, stated as such). Derived material is deterministic
//! in (key, tag, context, length), and distinct (tag, context) pairs derive
//! distinct material except with PRF-collision probability.
//!
//! What is NOT claimed: secrecy is conditional, not proven — the derived
//! material is secret only if (i) the KDF key is secret (the caller's
//! burden; in the seeding path it is DRBG output or pool seed material,
//! whose claimed entropy is measured by the 800-90B 6.3.1 estimator on
//! the accumulate_measured surface (ticket CEP-108, landed) or
//! caller-asserted on the accumulate surface, and whose hardware source
//! is ticket CEP-109), and (ii) HMAC-SHA-256 behaves as a PRF (a standard
//! assumption, not a theorem this model discharges). The per-process u64
//! handle salt consumed by the process manager keeps its own documented
//! path: `derive_salt` (the diffuser) with exact domain separation and NO
//! secrecy claim — that boundary is unchanged by this module, and a caller
//! who needs cryptographically secret handle material derives it here with
//! a full-length output. No side-channel or constant-time claim is made
//! anywhere in this model (design.md 9.9 residual).

use crate::error::RngError;
use crate::hmac::hmac_sha256_parts;
use crate::sha256::DIGEST_LEN;

/// Counter width in bytes: the SP 800-108 r parameter fixed at 32 bits by
/// this KDF specification (section 5.1 with the section 4 prerequisites).
pub const COUNTER_LEN: usize = 4;
/// Output-length field width in bytes ([L]2, big-endian bits).
pub const LENGTH_FIELD_LEN: usize = 4;
/// PRF output length in bytes (HMAC-SHA-256).
pub const PRF_OUTPUT_LEN: usize = DIGEST_LEN;
/// Maximum iterations per SP 800-108 5.1 step 2 with r = 32: n <= 2^32-1
/// (retained defense: the [L]2 field's domain bound below is the binding,
/// reachable ceiling).
pub const KDF_MAX_ITERATIONS: u64 = u32::MAX as u64;
/// Maximum derivable output in bytes: the [L]2 field carries the output
/// length in bits in r = 32 bits, so L <= 2^32-1 bits and the byte bound is
/// (2^32-1) / 8 = 536870911 (536870911 * 8 = 2^32-8 <= 2^32-1). A longer
/// request is a typed refusal, and this bound is REACHABLE on hosts that can
/// materialize a 512 MiB output slice.
pub const KDF_MAX_OUTPUT_BYTES: usize = (u32::MAX as u64 / BITS_PER_BYTE) as usize;
/// Fixed-input separator byte (SP 800-108 5.1: Label || 0x00 || Context).
const SEPARATOR: [u8; 1] = [0x00];
/// Number of message parts of one PRF call: counter, tag, separator,
/// context, [L]2.
const KDF_PART_SLOTS: usize = 5;

/// Derivation tag for per-process handle salt material: the audited path's
/// answer to the CIV-3 handle-salt scope, distinct from the diffuser's
/// `SEED_FOLD_TAG` domain separator (never shared across constructions).
pub const TAG_HANDLE_SALT: &[u8] = b"CIV-rng/handle-salt/v1";

/// Derives keying material in SP 800-108 counter mode: for i = 1..n,
/// K(i) = HMAC-SHA-256(key, [i]2 || tag || 0x00 || context || [L]2), the
/// concatenation of the K(i) truncated to the requested length.
///
/// Refusals (each leaves `out` untouched): empty key, empty tag, or empty
/// `out` ([`RngError::InvalidArgument`]); `out` above
/// [`KDF_MAX_OUTPUT_BYTES`] ([`RngError::RequestTooLarge`] — the
/// 128-GiB-scale ceiling is retained defense, unreachable from a
/// materializable slice on any supported target; standards 23.7).
// CEP:ID: CS-a144
// CEP:WHAT: Validates the key, tag, and output-length domain (empty arguments and the iteration ceiling), then streams the counter-mode PRF blocks into the caller's output slice with the exact-slice truncation of the last block.
// CEP:WHY: The audited derivation path needs the standard's counter-mode construction with the output-length domain as a typed refusal (the ticket text) and without a temp buffer (no_std, no allocation); the gates precede every PRF call so refusals are transactional on the caller's buffer.
// CEP:STATUS: complete
// CEP:FAILURE: RngError::InvalidArgument for an empty key, an empty tag, or a zero-length output; RngError::RequestTooLarge above KDF_MAX_OUTPUT_BYTES (retained defense, unreachable from the safe-code slice domain; standards 23.7); the propagated SHA-256 length arm is the same retained-defense class.
// CEP:ASSUMES: The message layout is the SP 800-108 5.1 order with r = 32 and a 4-byte [L]2 in bits (the standard fixes [L]2 at the r width; the round-2 review found the first transcription emitting an 8-byte field against this declared specification and repaired it to the 4-byte form with the L-domain bound as the reachable typed refusal); L is out.len() * 8 bits and must fit the 32-bit field; the tag policy is the caller contract documented at the module level.
// CEP:COST: O(n) HMAC evaluations, n = ceil(out.len() / 32).
// CEP:EVIDENCE: cargo test -p civ-rng test_kdf_counter_mode_differential_vectors, test_kdf_tag_policy_and_boundaries; Kani harness CS-b57.
// CEP:SECURITY: Threat model TM-3: the derived material's secrecy follows the module-level analysis (conditional on key secrecy and the PRF assumption, never claimed proven); distinct tags or contexts never share derivation paths by construction.
pub fn kdf_counter_mode(
    key: &[u8],
    tag: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), RngError> {
    if key.is_empty() || tag.is_empty() || out.is_empty() {
        return Err(RngError::InvalidArgument);
    }
    let length_bits = length_field_bits(out.len())?;
    let iterations = iteration_count(out.len());
    if iterations > KDF_MAX_ITERATIONS {
        return Err(RngError::RequestTooLarge);
    }
    let length_field = length_bits.to_be_bytes();
    let mut counter = COUNTER_START;
    let mut filled = 0;
    while filled < out.len() {
        let index = counter.to_be_bytes();
        let parts: [&[u8]; KDF_PART_SLOTS] = [&index, tag, &SEPARATOR, context, &length_field];
        let block = hmac_sha256_parts(key, &parts)?;
        let take = core::cmp::min(PRF_OUTPUT_LEN, out.len() - filled);
        out[filled..filled + take].copy_from_slice(&block[..take]);
        filled += take;
        counter += 1;
    }
    Ok(())
}

/// Bits per byte for the [L]2 field conversion.
const BITS_PER_BYTE: u64 = 8;
/// The [L]2 field value for an output length: the bit count, refused when
/// it does not fit the r = 32 field (the REACHABLE L-domain bound). Public
/// because the exact boundary (536870911 versus 536870912 bytes) is the
/// matrix's executable evidence and no test budget materializes a 512 MiB
/// output slice.
// CEP:WHAT: Converts an output byte length to the 4-byte [L]2 field's bit value, refusing a bit count above u32::MAX.
// CEP:WHY: The r = 32 [L]2 width is part of the declared KDF specification, and extracting the conversion makes the domain bound testable at its exact boundary (536870911 versus 536870912 bytes) without materializing a 512 MiB output slice.
// CEP:STATUS: complete
// CEP:FAILURE: Returns RngError::RequestTooLarge for a byte length whose bit count exceeds u32::MAX (out.len() above 536870911); total otherwise.
// CEP:ASSUMES: The caller passes a slice length (usize domain).
// CEP:COST: O(1); one multiplication and one domain conversion.
// CEP:EVIDENCE: unit test test_kdf_tag_policy_and_boundaries (the boundary arms).
// CEP:SECURITY: The bound is the fail-closed answer to the field-width truncation threat (standards 66.2 truncation rule).
pub fn length_field_bits(output_bytes: usize) -> Result<u32, RngError> {
    let bits = (output_bytes as u64) * BITS_PER_BYTE;
    match u32::try_from(bits) {
        Ok(bits) => Ok(bits),
        Err(_) => Err(RngError::RequestTooLarge),
    }
}
/// First counter value (SP 800-108 5.1 step 4: for i = 1 to n).
const COUNTER_START: u32 = 1;

/// Computes n = ceil(output_bytes / PRF output) with checked arithmetic.
// CEP:WHAT: Returns the iteration count for one output length.
// CEP:WHY: The 5.1 step 1 arithmetic must be exact and checked; the ceiling comparison is the typed refusal's basis.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over usize (the u64 conversion of a safe-code slice length cannot overflow).
// CEP:ASSUMES: out.len() is a materializable slice length.
// CEP:COST: O(1).
// CEP:EVIDENCE: The boundary arms of the CS-c121 matrix.
// CEP:SECURITY: None beyond the caller's length domain.
fn iteration_count(output_bytes: usize) -> u64 {
    let blocks = (output_bytes as u64) / (PRF_OUTPUT_LEN as u64);
    let rest = (output_bytes as u64) % (PRF_OUTPUT_LEN as u64);
    let extra = u64::from(rest > 0);
    blocks + extra
}
