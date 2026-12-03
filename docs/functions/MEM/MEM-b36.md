# proof_typed_wrong_type_refusal

Function ID: MEM-b36 (domain MEM)

## Tier 1: Beginner

Kani harness proving the typed slot authority (ticket CEP-105): allocation stamps exactly the allocating type's digest, wrong-type finalize is refused with transactional state identity, matching-type finalize succeeds and clears the stamp, and the handle taxonomy precedes the tag check.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; four slots of thirty-two bytes with the two proof types, symbolic type and handle choices, unwind 64; VERIFIED on the recorded 2026-12-03 run after the forged-handle Ok-arm and unwind repairs the first run disclosed (log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the stamp comparison is exact equality.
2. Truncation: the tag store is one entry per slot.
3. Wrapping: the digest is the u64 FNV-1a fold.
4. Error codes: TypeMismatch on the tag arm; the slab taxonomy before it.
