# test_cascade_invalidates_descendants

Function ID: CS-b08 (domain CS)

## Tier 1: Beginner

A test that revoking a capability with a child and a grandchild closes all three, and revokes exactly three.

## Tier 2: Silicon Reality

Builds a three-level chain in a 4-slot table, runs revoke_subtree with a capacity-sized worklist, and asserts the returned count is 3, every member's lookup fails closed, and the counter and popcount return to zero; the exact count pins the cascade against both under- and over-revocation.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none beyond the documented u32 generation residual.
4. Error codes: every member must classify as SlotEmpty after the cascade; a stale classification for a freshly revoked slot would fail the assertion.
