# CapabilityTable::revoke

Function ID: CS-a04 (domain CS)

## Tier 1: Beginner

Permanently closes the capability named by a handle. After revocation the same handle never resolves again, even if the slot is reused for a new capability.

## Tier 2: Silicon Reality

O(1) after the three fail-closed checks: generation advance (wrapping), rights, object, and parent scrub, occupancy clear, and one free-list push (head link load, head store) returning the slot to the pool in LIFO order (ticket CEP-13 closed). The generation advance is what keeps outstanding copies of the handle closed after slot reuse; the u32 wrap residual after 2^32 revocations of one slot is recorded in threat model TM-3 rather than silently assumed. Cascading revocation of a whole derivation tree is the separate revoke_subtree operation (CS-b04).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: generation uses wrapping_add; the wrap residual is documented (Law 2), not hidden.
4. Error codes: InvalidSlot, SlotEmpty, StaleHandle; no-mutation on every rejection pinned by test_revoke_state_unchanged_on_error.
