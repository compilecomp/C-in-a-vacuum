# Mutex::lock

Function ID: CS-a75 (domain CS)

## Tier 1: Beginner

Locks the mutex for a given owner. If it is unlocked, the caller becomes the owner. If the same owner already holds it, the recursion depth increases (up to a limit of 16). If a different owner holds it, the call fails with a typed error and the state does not change; blocking on that error is the caller's decision.

## Tier 2: Silicon Reality

O(1): at most two comparisons and one state write; allocation-free. The linearization point is the state transition itself (Unlocked to Locked{owner, 1}, or the recursion increment); the intended x86-64 mapping is LOCK CMPXCHG on the packed state word comparing against the Unlocked encoding and swapping in the owner (the retry loop is the port's scope, ticket CEP-96), with the recursive path a LOCK CMPXCHG that compares the owner field and increments the recursion field. Modeled memory-ordering contract: Acquire on the acquisition transition; the acquiring thread's subsequent accesses observe every write made before the corresponding release. The MutexHeld refusal encodes the would-block signal the caller's blocking policy consumes (park and enqueue are outside the model, per the crate's model boundary); try_lock is the same transition with contention encoded as Ok(false).

## Silent Failure Checklist

1. Fallbacks: none; contention is a typed refusal, never a silent grant.
2. Truncation: none; the owner is the full u64 id.
3. Wrapping: the recursion count never wraps; the RECURSION_LIMIT (16) check precedes the u16 increment (harness CS-b23, test_mutex_recursion_limit).
4. Error codes: MutexHeld for a foreign owner and RecursionLimit at depth 16, both with state unchanged.
