# test_subtree_state_unchanged_on_error

Function ID: CS-b11 (domain CS)

## Tier 1: Beginner

A test that forged cascade roots (out of range, stale, empty slot) are rejected exactly like single-target revoke, with no state change.

## Tier 2: Silicon Reality

Three forged handles exercise the three validation arms (InvalidSlot beyond the table, StaleHandle with a mismatched generation, SlotEmpty on an unallocated slot); each must classify exactly as revoke would and leave the complete state witness unchanged, so the cascade inherits the fail-closed classification of the primitive it is built on instead of inventing outcomes.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: the stale case uses wrapping_add(1) on the generation, mirroring the TM-3 adversary.
4. Error codes: only InvalidSlot, SlotEmpty, and StaleHandle are acceptable; the live capability must survive every forged attempt.
