// CEP:FILE: source/kernel/civ-rng/src/hmac.rs
// CEP:WHAT: HMAC with SHA-256 (FIPS 198-1 / RFC 2104) over a multi-part message interface: key preparation (hash-then-pad or pad), the inner and outer keyed hashes, and the exact part-concatenation contract.
// CEP:WHY: design.md 9.4 (pre-restructure citation preserved per ticket CEP-155) requires the audited derivation path (ticket CEP-107) to use reviewed-standard primitives; HMAC is the PRF under the DRBG (NIST SP 800-90A rev 1 section 10.1.2) and the KDF (NIST SP 800-108), and its correctness is pinned by the RFC 4231 published test cases rather than by internal consistency alone.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: Propagates the SHA-256 length refusal (RngError::RequestTooLarge, retained defense unreachable from the safe-code input domain; standards 23.7); every propagated refusal leaves no partial state (HMAC is stateless over its inputs); no panic on any input, including empty keys, empty messages, and keys of every length class.
// CEP:ASSUMES: Keys longer than the block length are hashed first (FIPS 198-1 step 2), keys of any other length are zero-padded; the ipad/opad are the published 0x36/0x5c; this is a model implementation of the standard, not an independently reviewed constant-time build (design.md 34.6/9.9 residual, ticket CEP-107 narrow record).
// CEP:COST: O(key length + message length): two SHA-256 evaluations over the padded key blocks plus the message (inner) and the 32-byte digest (outer); no allocation.
// CEP:EVIDENCE: RFC 4231 test cases 1 and 2 (HMAC-SHA-256) and the truncation form of case 1 as exact regression asserts in source/kernel/civ-rng/tests/sha256_hmac_tests.rs (matrix CS-c118); Kani harness CS-b55 proves part-splitting equivalence over a symbolic message with a fixed key.
// CEP:SECURITY: HMAC is the PRF assumption carrier of this crate: the model claims exact construction correctness (pinned by the RFC vectors), never the PRF property itself; timing side channels are NOT claimed closed (design.md 9.9 residual).
//! HMAC with SHA-256 (FIPS 198-1 / RFC 2104).

use crate::error::RngError;
use crate::sha256::{Sha256, BLOCK_LEN, DIGEST_LEN};

/// ipad byte (FIPS 198-1: 0x36 repeated to the block length).
const INNER_PAD_BYTE: u8 = 0x36;
/// opad byte (FIPS 198-1: 0x5c repeated to the block length).
const OUTER_PAD_BYTE: u8 = 0x5c;

/// HMAC-SHA-256 MAC length in bytes (equal to the digest length; this crate
/// never truncates at the HMAC layer — the DRBG and KDF slice their outputs
/// after full-length MACs).
pub const MAC_LEN: usize = DIGEST_LEN;

/// Computes HMAC-SHA-256 of the concatenation of the message parts under the
/// given key.
///
/// The message is the exact byte concatenation `parts[0] || parts[1] || ...`;
/// an empty parts list is the empty message, and a zero-length key is
/// accepted (FIPS 198-1 / RFC 2104 define keys of every length, zero
/// included; callers of the audited derivation paths enforce their own key
/// minimums).
// CEP:ID: CS-a136
// CEP:WHAT: Prepares the key (hash-then-pad when longer than the block, pad otherwise), then computes SHA256(key^ipad || parts) and SHA256(key^opad || inner digest) and returns the 32-byte MAC.
// CEP:WHY: HMAC is the single PRF used by the DRBG update and the KDF iteration, so one exact, part-based implementation (no intermediate concatenation buffers, no allocation) serves both and is pinned once by the RFC 4231 vectors; the parts contract keeps arbitrarily long messages computable without materializing them.
// CEP:STATUS: complete
// CEP:FAILURE: Propagates RngError::RequestTooLarge from the SHA-256 length gate (retained defense, standards 23.7); no panic on any input; stateless over inputs, so no partial state exists on a propagated refusal.
// CEP:ASSUMES: The key preparation and pad bytes are the FIPS 198-1/RFC 2104 published rules; the returned MAC is the full 32 bytes (truncation, where needed, is the caller's slice of the returned value and is pinned by the RFC 4231 truncation vector in the CS-c118 matrix).
// CEP:COST: O(key + message length): key preparation plus two SHA-256 evaluations.
// CEP:EVIDENCE: cargo test -p civ-rng test_hmac_rfc4231_vectors, test_hmac_key_and_message_boundaries; Kani harness CS-b55.
// CEP:SECURITY: Threat model TM-2: keys and message parts are untrusted-length inputs; all lengths are absorbed by the checked SHA-256 streaming path; no key bytes cross any interface beyond the returned MAC.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; MAC_LEN], RngError> {
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = {
            let mut hasher = Sha256::new();
            hasher.update(key)?;
            hasher.finalize()?
        };
        key_block[..DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut inner_pad = [INNER_PAD_BYTE; BLOCK_LEN];
    xor_bytes(&mut inner_pad, &key_block);
    inner.update(&inner_pad)?;
    for part in parts {
        inner.update(part)?;
    }
    let inner_digest = inner.finalize()?;
    let mut outer = Sha256::new();
    let mut outer_pad = [OUTER_PAD_BYTE; BLOCK_LEN];
    xor_bytes(&mut outer_pad, &key_block);
    outer.update(&outer_pad)?;
    outer.update(&inner_digest)?;
    outer.finalize()
}

/// XORs a key block into a pad block in place (both are block-length).
// CEP:WHAT: Folds the prepared key into one ipad/opad block in place.
// CEP:WHY: The keyed-pad step of FIPS 198-1; a named helper keeps the inner and outer paths textually identical so a drift between them is visible in review.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over block-length slices (no index can go out of range).
// CEP:ASSUMES: Both slices are exactly the block length (enforced by the caller's construction).
// CEP:COST: O(BLOCK_LEN).
// CEP:EVIDENCE: RFC 4231 vectors through hmac_sha256_parts.
// CEP:SECURITY: In-place fold of caller-provided key material; nothing crosses an interface.
fn xor_bytes(pad: &mut [u8; BLOCK_LEN], key: &[u8; BLOCK_LEN]) {
    for i in 0..BLOCK_LEN {
        pad[i] ^= key[i];
    }
}
