# proof_mutex_owner_exclusivity

Function ID: CS-b23 (domain CS)

## Tier 1: Beginner

A Kani harness proving the mutex belongs to exactly one owner: after locking as one symbolic owner, a lock by any different owner fails with the state byte-for-byte unchanged, an unlock by anyone other than the owner fails the same way, and the owner's own unlock only releases or decrements.

## Tier 2: Silicon Reality

Bounded model check over two symbolic u64 owners plus a symbolic unlocker (full u64 range, the TM-2 adversary); the state witness is the complete MutexState value (enum with owner and recursion), compared across every refusal so a partial mutation cannot hide. The same-owner arm proves recursion increments to exactly two; the foreign arms prove the MutexHeld and NotOwner classifications. Unwind 8 covers the straight-line sequence (no loops beyond the state machine's own match arms). The LOCK CMPXCHG/XCHG realization of these transitions and their Acquire/Release ordering are the kernel port's scope (ticket CEP-96); what this harness pins is the state-machine content the port must preserve. Bounds and result status are registered in verification/proof-registry.json.

## Silent Failure Checklist

1. Fallbacks: none; every refusal path asserts the exact unchanged state.
2. Truncation: none; owner comparison is the full u64 symbolic range.
3. Wrapping: the recursion depth stays within [1, RECURSION_LIMIT] on these paths; the guard makes the u16 increment overflow-free.
4. Error codes: MutexHeld for the foreign lock and NotOwner for the foreign unlock are the only classifications accepted on those arms; anything else aborts cargo kani with a counterexample; the result is recorded only from an actual run (recorded central run 2026-12-01: VERIFIED, 0 failed checks; log verification/evidence/kani/).
