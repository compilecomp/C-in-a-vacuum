# test_mutex_owner_exclusivity_and_non_owner_unlock

Function ID: CS-c55 (domain CS)

## Tier 1: Beginner

A test that one owner's lock succeeds, another owner's lock and try_lock both fail without changing anything, another owner's unlock is refused without changing anything, unlock on an unlocked mutex is refused, and try_lock from unlocked acquires.

## Tier 2: Silicon Reality

The state witness is the complete MutexState value (owner plus recursion), compared after every refusal so a partial mutation cannot hide; the three distinct owner ids (0xAAAA0001, 0xBBBB0002, 0xCCCC0003) exercise the full u64 equality the LOCK CMPXCHG state-word comparison realizes in the port (ticket CEP-96). try_lock's Ok(false) encoding of foreign contention is pinned alongside lock's MutexHeld encoding, proving the two entry points apply the same transition machine. The recursion field is one at every comparison point, so any recursion drift fails the witness.

## Silent Failure Checklist

1. Fallbacks: none; foreign operations are refused, never silently ignored.
2. Truncation: none; owner ids are full u64 values.
3. Wrapping: recursion stays at one on these paths; the bound is covered by test_mutex_recursion_limit.
4. Error codes: MutexHeld for the foreign lock, NotOwner for the foreign unlock, NotHeld for the unlocked unlock; anything else fails the test.
