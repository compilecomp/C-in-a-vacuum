# Slab::free

Function ID: MEM-a44 (domain MEM)

## Tier 1: Beginner

Returns the slot named by a handle to the free list after validating the handle's index, the slot's occupancy, and its generation.

## Tier 2: Silicon Reality

O(1): three sequenced checks (bounds, occupancy, generation), at most one object-length poison fill, one eight-byte link write, one metadata word, one counter update. The generation advance on free is what makes stale handles fail later: reuse of a freed slot issues handles with the new generation, so a pre-free handle resolves to StaleHandle. The 2^32 wrap residual (one slot freed 2^32 times can alias a generation-zero handle) is documented in threat model TM-3, not hidden.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is a typed error with bit-for-bit unchanged control state.
2. Truncation: the index comes from the handle's low 32 bits and is bounds-checked against the metadata length before any use.
3. Wrapping: the generation advance wraps by design at 2^32 and is the declared residual risk.
4. Error codes: InvalidSlot, SlotNotLive (double free or never allocated), StaleHandle; classification order pinned by test_free_refuses_forged_and_stale_handles and Kani harness MEM-b09.
