# Mutex::unlock

Function ID: CS-a76 (domain CS)

## Tier 1: Beginner

Releases the mutex, but only for the owner. At recursion depth one the mutex becomes unlocked; above one the depth decreases by one. A call by anyone other than the recorded owner, or on an unlocked mutex, fails with a typed error and nothing changes.

## Tier 2: Silicon Reality

O(1): at most two comparisons and one state write; allocation-free. The linearization point is the transition to Unlocked (or the recursion decrement); the intended x86-64 mapping is XCHG storing the Unlocked encoding (an exchange is implicitly LOCKed on x86-64; a Release store of the Unlocked word also suffices on that architecture, and the port records the choice under ticket CEP-96), with the recursive case a LOCK CMPXCHG decrementing the recursion field. Modeled memory-ordering contract: Release on the final unlock; the owner's critical-section writes happen-before the next owner's acquisition, which is the edge mutual exclusion depends on. The owner equality check against the state word's owner field is the ownership authority: a hostile caller passing any other u64 id is refused with the state byte-for-byte unchanged, pinned over symbolic ids by harness CS-b23 and by test_mutex_owner_exclusivity_and_non_owner_unlock.

## Silent Failure Checklist

1. Fallbacks: none; a non-owner unlock is refused, never treated as the owner's.
2. Truncation: none; the owner comparison is the full u64.
3. Wrapping: the recursion decrement is guarded (depth > 1), so it cannot underflow (harness CS-b23).
4. Error codes: NotOwner for a non-owner and NotHeld for an unlocked mutex, both with state unchanged.
