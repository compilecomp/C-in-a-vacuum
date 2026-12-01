# test_tid_roundtrip_encoding

Function ID: CS-c33 (domain CS)

## Tier 1: Beginner

Checks that slot index and generation pack and unpack exactly, that the maximal fields round-trip, and that a raw all-ones value decodes as the maximal fields rather than something unexpected.

## Tier 2: Silicon Reality

O(1) assertions over known bit patterns: a 48-bit generation and a u16 slot index, the maximal (MAX_SLOT_INDEX, GENERATION_MASK) pair, the raw u64::MAX forgery, and the masking of an over-range generation at packing.

## Silent Failure Checklist

1. Fallbacks: none; every pattern is asserted to an exact value.
2. Truncation: over-range generations are masked to the 48-bit field at packing (asserted).
3. Wrapping: none; wrapping_add on the maximal generation is used only to probe the mask.
4. Error codes: none at this layer; resolution of forged values is covered by test_forged_tids_fail_closed.
