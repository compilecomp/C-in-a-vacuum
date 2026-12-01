# ThreadTable::lookup

Function ID: CS-a53 (domain CS)

## Tier 1: Beginner

Resolves a thread identifier to its lifecycle state. Every identifier that is not exactly the live thread in that slot is refused with a typed error.

## Tier 2: Silicon Reality

O(1): one bounds check against the backing length, one occupancy check, one generation compare, one discriminant read. Total over every u64 raw identifier value; there is no input that panics or returns an untyped failure.

## Silent Failure Checklist

1. Fallbacks: none; resolution is exact or refused.
2. Truncation: the slot index is extracted by u16 truncation of the low 16 bits, which discards only generation bits that the generation compare then validates.
3. Wrapping: none; the generation comparison is exact over the 48-bit field.
4. Error codes: InvalidTid (index outside the table), TidEmpty (slot unallocated), StaleTid (generation mismatch).
