# test_entry_codec_matrix

Function ID: MEM-c01 (domain MEM)

## Tier 1: Beginner

Unit and property test: walks every one-bit flag combination below bit 8 (128 raw values), checks the known-bit round-trips and the refused combinations, rejects unknown bits in both decode directions (bit 8 and bit 52), pins the transition encoding, and renders every error variant.

## Tier 2: Silicon Reality

The 128-value span crosses the known-set boundary at bit 7, so the loop exercises both the accept arm (0..=127 minus unknown bits 3, 4 and the PAT-position gap: bits 0, 1, 2, 5, 6, 7 are known) and the reject arm (bits 3, 4 inside the span; bit 8 and bit 52 pinned as named boundary constants). The dirty-without-accessed refusal is asserted at the minting gate, misaligned and beyond-52-bit physical addresses are asserted to be refused rather than truncated, and the Display totality check renders all 15 variants with fixed non-empty messages.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: misaligned and overflowing physical addresses are asserted refused, which is the no-truncation property.
3. Wrapping: PA_OVERFLOW is u64::MAX, the extreme of the encodable window test.
4. Error codes: ReservedFlags, InvalidFlags, and InvalidAddress classifications are pinned by name.
