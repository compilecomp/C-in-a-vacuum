# civ-exn test_page_fault_decode_bits_and_round_trip

Function ID: CS-c84 (domain CS)

## Tier 1: Beginner

The codec matrix: the zero code decodes to all-false; each single modeled
bit decodes to exactly its named boolean; every one of the 32 modeled
patterns round-trips exactly through decode and encode with every decoded
boolean matching its bit; codes with model-unknown bits mask to their
modeled part on re-encode; unknown_bits returns exactly the discarded
bits; and the manual constructor builds the all-bits record that decodes
from the full mask.

## Tier 2: Silicon Reality

The test is the regression mirror of Kani harness CS-b38 over the full
modeled pattern space: bit-level decode agreement, the exact inverse, and
honest masking. The unknown-bit scenarios use codes with only high bits
set and with all bits set, proving the mask drops exactly the
model-unknown bits and nothing else. The bit meanings pinned here (P
protection versus not-present, W/R, U/S, RSVD, I/D) follow Intel 64 and
IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6,
"Interrupts and Exceptions"; the protection-key and enclave bits at 5 and
6 are deliberately outside the assertions, per ticket CEP-115.

## Silent Failure Checklist

1. Fallbacks: none; every pattern is asserted on both directions.
2. Truncation: declared: high bits are masked and asserted to be reported by unknown_bits, so the loss is observable.
3. Wrapping: none; bit operations only.
4. Error codes: none; the codec is total.
