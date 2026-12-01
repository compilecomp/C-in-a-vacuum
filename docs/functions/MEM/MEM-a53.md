# Slab::state

Function ID: MEM-a53 (domain MEM)

## Tier 1: Beginner

Returns the slab's complete control state as a read-only snapshot: live counter, free-list head, and the metadata slice.

## Tier 2: Silicon Reality

O(1): one tuple of an integer, an option, and a shared slice reference. The witness exists because transactionality assertions compare state before and after a refused operation across every mutable control field, and external tests cannot read crate-private fields; the shared borrow guarantees no mutation escapes through the witness.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; total accessor used by test_free_refuses_forged_and_stale_handles for bit-for-bit state comparison.
