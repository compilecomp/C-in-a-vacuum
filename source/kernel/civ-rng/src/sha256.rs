// CEP:FILE: source/kernel/civ-rng/src/sha256.rs
// CEP:WHAT: The SHA-256 message digest (FIPS 180-4 section 6.2) as a streaming hasher over caller-borrowed message slices with a checked message-length gate, plus the one-shot digest wrapper.
// CEP:WHY: design.md 9.4 (pre-restructure citation preserved per ticket CEP-155) requires the audited cryptographic derivation path (ticket CEP-107) to rest on named, reviewed standards; SHA-256 is the hash primitive under HMAC (FIPS 198-1), HMAC-DRBG (NIST SP 800-90A rev 1 section 10.1.2), and the SP 800-108 KDF, and its correctness is pinned by the FIPS 180-4 example vectors rather than by internal consistency alone.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-107
// CEP:FAILURE: update refuses a message that would push the accumulated length above MAX_MESSAGE_BYTES with RngError::RequestTooLarge (the 64-bit length field cannot represent it); finalize refuses the same class if a state was constructed past the gate; every refusal leaves the hasher state untouched; no panic on any input.
// CEP:ASSUMES: The length gate arm is retained defense, unreachable from the safe-code input domain (a slice longer than 2^61-1 bytes cannot be materialized without unsafe construction; standards 23.7); the compression arithmetic is the FIPS 180-4 wrapping-add/rotate arithmetic and never panics; this is a model implementation of the standard, not an independently reviewed constant-time build (design.md 34.6/9.9 residual, ticket CEP-107 narrow record).
// CEP:COST: O(message length) with one compression per 64-byte block; state is 8 words + a 64-byte buffer + a length counter; no allocation.
// CEP:EVIDENCE: FIPS 180-4 example vectors ("abc" one-block, the two-block message, the 448-bit/112-byte multi-block message, and the empty message) as exact regression asserts in source/kernel/civ-rng/tests/sha256_hmac_tests.rs (matrix CS-c117); Kani harness CS-b55 exercises the compression over a symbolic message block.
// CEP:SECURITY: The digest is a public, unkeyed function: secrecy is not a claim of this module (threat model TM-2 inputs are hashed without inspection); the claim is exact conformance to FIPS 180-4 so every construction built on top of it inherits a pinned primitive.
//! SHA-256 message digest (FIPS 180-4).
//!
//! Streaming hasher plus a one-shot wrapper, over caller-borrowed slices,
//! allocation-free and total. Correctness is pinned against the FIPS 180-4
//! example vectors (see the CS-c117 matrix) and the NIST/RFC vectors of the
//! constructions layered above it.

use crate::error::RngError;

/// Digest length in bytes (the FIPS 180-4 security strength for SHA-256).
pub const DIGEST_LEN: usize = 32;
/// Compression block length in bytes.
pub const BLOCK_LEN: usize = 64;
/// Shift for accumulating big-endian message words from bytes.
const BYTE_SHIFT: u32 = 8;
/// Schedule words expanded per block (FIPS 180-4 6.2.2: W[16..64]).
const SCHEDULE_WORDS: usize = 64;
/// Rounds per compression (FIPS 180-4 6.2.2).
const ROUND_COUNT: usize = 64;
/// Message words in the working state.
const STATE_WORDS: usize = 8;
/// First schedule index produced by expansion.
const EXPANSION_START: usize = 16;
/// Schedule lookback W[i-16] (FIPS 180-4 message schedule).
const SCHEDULE_FULL_BACK: usize = 16;
/// Schedule lookback W[i-15] (σ0 term input).
const SIGMA_SMALL_BACK: usize = 15;
/// Schedule lookback W[i-7] (middle term input).
const SCHEDULE_MID_BACK: usize = 7;
/// Schedule lookback W[i-2] (σ1 term input).
const SIGMA_LARGE_BACK: usize = 2;
/// Offset where the length field begins inside the final padded block.
const LENGTH_FIELD_OFFSET: usize = 56;
/// Padding delimiter byte (FIPS 180-4: append 0x80 then zeros).
const PAD_DELIMITER: u8 = 0x80;
/// Maximum message length in bytes: the 64-bit length field counts bits, so
/// bytes are bounded by u64::MAX / 8 (a retained defense; see the file header).
pub const MAX_MESSAGE_BYTES: u64 = u64::MAX / 8;

/// σ0 rotation constants (FIPS 180-4 4.1.2 message schedule, σ0 term).
const SIGMA_SMALL_LOW: u32 = 7;
/// σ0 rotation constants, second angle.
const SIGMA_SMALL_HIGH: u32 = 18;
/// σ0 right-shift amount.
const SIGMA_SMALL_SHIFT: u32 = 3;
/// σ1 rotation constants, first angle.
const SIGMA_LARGE_LOW: u32 = 17;
/// σ1 rotation constants, second angle.
const SIGMA_LARGE_HIGH: u32 = 19;
/// σ1 right-shift amount.
const SIGMA_LARGE_SHIFT: u32 = 10;
/// Σ1 (e) rotation constants, first angle.
const ROUND_E_LOW: u32 = 6;
/// Σ1 (e) rotation constants, second angle.
const ROUND_E_HIGH: u32 = 11;
/// Σ1 (e) rotation constants, third angle.
const ROUND_E_TOP: u32 = 25;
/// Σ0 (a) rotation constants, first angle.
const ROUND_A_LOW: u32 = 2;
/// Σ0 (a) rotation constants, second angle.
const ROUND_A_HIGH: u32 = 13;
/// Σ0 (a) rotation constants, third angle.
const ROUND_A_TOP: u32 = 22;

/// The FIPS 180-4 section 5.3.3 initial hash value.
const INITIAL_STATE: [u32; STATE_WORDS] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The FIPS 180-4 section 4.2.2 round constants.
const ROUND_CONSTANTS: [u32; ROUND_COUNT] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The streaming SHA-256 hasher.
///
/// Build with [`Sha256::new`], feed message slices with
/// [`Sha256::update`], and extract the digest with [`Sha256::finalize`].
/// The hasher owns only fixed-size state, so it lives wherever the caller
/// places it (the crate's caller-owned-state convention).
pub struct Sha256 {
    state: [u32; STATE_WORDS],
    buffer: [u8; BLOCK_LEN],
    buffer_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    // CEP:WHAT: Defaults to the fresh hasher (identical to Sha256::new) so the struct satisfies the common trait bounds callers expect.
    // CEP:WHY: Core trait parity: Default lets callers place a zeroed hasher and mirrors the health-test states' derive pattern without exposing internals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total and infallible.
    // CEP:ASSUMES: Semantics identical to Sha256::new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-rng streaming tests in tests/sha256_hmac_tests.rs.
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Returns a fresh hasher over the FIPS 180-4 initial state.
    // CEP:ID: CS-a131
    // CEP:WHAT: Constructs the streaming hasher at the initial state, an empty block buffer, and a zero message length.
    // CEP:WHY: Every digest computation must start from the standard's published initial state so the FIPS 180-4 example vectors pin the whole chain, not a drifted one.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: The initial state and round constants are the FIPS 180-4 published values (pinned by the KAT matrix CS-c117).
    // CEP:COST: O(1): one copy of eight words plus a 64-byte zero.
    // CEP:EVIDENCE: cargo test -p civ-rng test_sha256_fips1804_vectors (every vector starts from this constructor).
    // CEP:SECURITY: No secret crosses this boundary; the hasher is unkeyed by definition.
    pub fn new() -> Self {
        Sha256 {
            state: INITIAL_STATE,
            buffer: [0; BLOCK_LEN],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Absorbs one message slice, refusing lengths that would overflow the
    /// 64-bit length field.
    ///
    /// The refusal is typed ([`RngError::RequestTooLarge`]) and leaves the
    /// hasher state untouched: the length gate is evaluated before any byte
    /// is buffered or compressed (transactional refusal).
    // CEP:ID: CS-a132
    // CEP:WHAT: Validates the projected total length against MAX_MESSAGE_BYTES before mutating, then absorbs the slice through the block buffer, compressing only full blocks.
    // CEP:WHY: Checked arithmetic is the crate's law (standards 66.1): a silent wrap of the length counter would corrupt the padding and therefore every digest above it; the gate is placed before mutation so refusals stay transactional.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RngError::RequestTooLarge when total_len + data.len() would exceed MAX_MESSAGE_BYTES (retained defense, unreachable from the safe-code input domain; standards 23.7); no panic on any input.
    // CEP:ASSUMES: The length arm is defense: materializing a slice past 2^61-1 bytes is not possible in safe Rust on any supported target.
    // CEP:COST: O(data length) with one compression per full 64-byte block.
    // CEP:EVIDENCE: cargo test -p civ-rng test_sha256_streaming_partitions (partition equivalence over the one-shot values).
    // CEP:SECURITY: Message bytes are absorbed without inspection (threat model TM-2); the length check is the only input opinion.
    pub fn update(&mut self, data: &[u8]) -> Result<(), RngError> {
        let projected = match self.total_len.checked_add(data.len() as u64) {
            Some(total) if total <= MAX_MESSAGE_BYTES => total,
            _ => return Err(RngError::RequestTooLarge),
        };
        self.total_len = projected;
        let mut taken = 0;
        if self.buffer_len > 0 {
            let room = BLOCK_LEN - self.buffer_len;
            let take = core::cmp::min(room, data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            taken = take;
            if self.buffer_len == BLOCK_LEN {
                let block = self.buffer;
                compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }
        while data.len() - taken >= BLOCK_LEN {
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(&data[taken..taken + BLOCK_LEN]);
            compress(&mut self.state, &block);
            taken += BLOCK_LEN;
        }
        let rest = data.len() - taken;
        if rest > 0 {
            self.buffer[..rest].copy_from_slice(&data[taken..]);
            self.buffer_len = rest;
        }
        Ok(())
    }

    /// Pads per FIPS 180-4 (0x80, zeros, 64-bit big-endian bit length) and
    /// returns the 32-byte digest.
    // CEP:ID: CS-a133
    // CEP:WHAT: Appends the padding and length field through the block buffer, compresses the final blocks, and returns the big-endian digest words.
    // CEP:WHY: The padding rule is where a digest implementation silently drifts (55/56/63/64/119/120-byte messages cross block boundaries differently); finalizing through the same buffer path as update makes streaming and one-shot digests agree by construction, and the boundary matrix pins it.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RngError::RequestTooLarge if the accumulated length exceeds MAX_MESSAGE_BYTES (retained defense behind the update gate; standards 23.7); no panic on any input.
    // CEP:ASSUMES: total_len <= MAX_MESSAGE_BYTES is maintained by update, so the bit-length field always fits (checked here as well).
    // CEP:COST: O(1): at most two compressions.
    // CEP:EVIDENCE: cargo test -p civ-rng test_sha256_fips1804_vectors, test_sha256_padding_boundaries.
    // CEP:SECURITY: The digest is public output; no secrecy claim exists at this layer.
    pub fn finalize(mut self) -> Result<[u8; DIGEST_LEN], RngError> {
        let bit_len = match self.total_len.checked_mul(BITS_PER_BYTE) {
            Some(bits) => bits,
            None => return Err(RngError::RequestTooLarge),
        };
        // FIPS 180-4 padding: exactly one 0x80 delimiter follows the
        // message, then zero bytes until the block holds exactly eight
        // free bytes, then the 64-bit big-endian bit length; when the
        // buffered tail leaves fewer than nine free bytes the padding
        // spills into a second block (the delimiter is never repeated).
        self.buffer[self.buffer_len] = PAD_DELIMITER;
        self.buffer_len += 1;
        while self.buffer_len != LENGTH_FIELD_OFFSET {
            if self.buffer_len == BLOCK_LEN {
                let block = self.buffer;
                compress(&mut self.state, &block);
                self.buffer = [0u8; BLOCK_LEN];
                self.buffer_len = 0;
            }
            self.buffer[self.buffer_len] = 0;
            self.buffer_len += 1;
        }
        let length_field = bit_len.to_be_bytes();
        self.buffer[LENGTH_FIELD_OFFSET..BLOCK_LEN].copy_from_slice(&length_field);
        let block = self.buffer;
        compress(&mut self.state, &block);
        let mut digest = [0u8; DIGEST_LEN];
        let mut word_index = 0;
        while word_index < STATE_WORDS {
            let word = self.state[word_index].to_be_bytes();
            let base = word_index * DIGEST_WORD_LEN;
            digest[base..base + DIGEST_WORD_LEN].copy_from_slice(&word);
            word_index += 1;
        }
        Ok(digest)
    }
}

/// Bits per byte for the length field conversion.
const BITS_PER_BYTE: u64 = 8;
/// Digest bytes per state word.
const DIGEST_WORD_LEN: usize = 4;

/// The FIPS 180-4 section 6.2.2 compression function over one block.
///
/// Pure function of the state and block: message schedule expansion, the 64
/// rounds, and the feed-forward addition, all in the standard's wrapping
/// arithmetic. Private because the crate's public surface is the hasher.
// CEP:ID: CS-a134
// CEP:WHAT: Expands the 16 block words to the 64-word schedule, runs the 64 rounds over the working variables, and adds them feed-forward into the state.
// CEP:WHY: This is the single place the algorithm lives; every digest the crate produces (HMAC, DRBG, KDF) flows through it, and the FIPS 180-4 vectors pin it end to end.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every state and block (wrapping adds and rotates are the documented arithmetic, never overflow panics).
// CEP:ASSUMES: The rotation angles and round constants are the FIPS 180-4 published values.
// CEP:COST: O(1) per block: 48 schedule steps plus 64 rounds.
// CEP:EVIDENCE: cargo test -p civ-rng test_sha256_fips1804_vectors; Kani harness CS-b55 runs it over a symbolic block.
// CEP:SECURITY: Unkeyed public transformation; no secrecy claim.
fn compress(state: &mut [u32; STATE_WORDS], block: &[u8; BLOCK_LEN]) {
    let mut schedule = [0u32; SCHEDULE_WORDS];
    let (chunks, _rest) = block.as_chunks::<DIGEST_WORD_LEN>();
    for (i, chunk) in chunks.iter().enumerate() {
        let mut word = 0u32;
        for byte in chunk {
            word = (word << BYTE_SHIFT) | u32::from(*byte);
        }
        schedule[i] = word;
    }
    for i in EXPANSION_START..SCHEDULE_WORDS {
        let word_full_back = schedule[i - SCHEDULE_FULL_BACK];
        let word_small_back = schedule[i - SIGMA_SMALL_BACK];
        let small = word_small_back.rotate_right(SIGMA_SMALL_LOW)
            ^ word_small_back.rotate_right(SIGMA_SMALL_HIGH)
            ^ (word_small_back >> SIGMA_SMALL_SHIFT);
        let word_large_back = schedule[i - SIGMA_LARGE_BACK];
        let large = word_large_back.rotate_right(SIGMA_LARGE_LOW)
            ^ word_large_back.rotate_right(SIGMA_LARGE_HIGH)
            ^ (word_large_back >> SIGMA_LARGE_SHIFT);
        let sum = word_full_back.wrapping_add(small);
        schedule[i] = sum
            .wrapping_add(schedule[i - SCHEDULE_MID_BACK])
            .wrapping_add(large);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for round in 0..ROUND_COUNT {
        let upper = e.rotate_right(ROUND_E_LOW)
            ^ e.rotate_right(ROUND_E_HIGH)
            ^ e.rotate_right(ROUND_E_TOP);
        let choose = (e & f) ^ ((!e) & g);
        let temp_one = h
            .wrapping_add(upper)
            .wrapping_add(choose)
            .wrapping_add(ROUND_CONSTANTS[round])
            .wrapping_add(schedule[round]);
        let lower = a.rotate_right(ROUND_A_LOW)
            ^ a.rotate_right(ROUND_A_HIGH)
            ^ a.rotate_right(ROUND_A_TOP);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp_two = lower.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp_one);
        d = c;
        c = b;
        b = a;
        a = temp_one.wrapping_add(temp_two);
    }
    let working = [a, b, c, d, e, f, g, h];
    for i in 0..STATE_WORDS {
        state[i] = state[i].wrapping_add(working[i]);
    }
}

/// One-shot digest of a message slice (equivalent to `new`, one `update`,
/// `finalize`).
// CEP:ID: CS-a135
// CEP:WHAT: Computes the digest of one contiguous message in a single call.
// CEP:WHY: The one-shot form is the KAT surface for the FIPS 180-4 example vectors and the convenience for short model messages; it delegates to the streaming path so the two cannot diverge.
// CEP:STATUS: complete
// CEP:FAILURE: Propagates the update/finalize length refusal (retained defense, standards 23.7); no panic on any input.
// CEP:ASSUMES: Same domain as the streaming hasher.
// CEP:COST: O(message length).
// CEP:EVIDENCE: cargo test -p civ-rng test_sha256_fips1804_vectors.
// CEP:SECURITY: Public digest; no secrecy claim.
pub fn sha256_digest(message: &[u8]) -> Result<[u8; DIGEST_LEN], RngError> {
    let mut hasher = Sha256::new();
    hasher.update(message)?;
    hasher.finalize()
}
