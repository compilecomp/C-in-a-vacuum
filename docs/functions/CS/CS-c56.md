# test_mutex_recursion_limit

Function ID: CS-c56 (domain CS)

## Tier 1: Beginner

A test that the same owner can nest acquisitions up to the recursion limit (16), the next attempt fails with a typed error and the depth stays at the limit, and the owner's unlocks peel exactly one level at a time down to unlocked.

## Tier 2: Silicon Reality

The loop nests to RECURSION_LIMIT (16, the named constant) and asserts the depth at saturation, after both refused entry points (lock and try_lock share the transition machine), after one owner unlock (depth 15), and through the unwind loop to the Unlocked witness with owner None. The u16 recursion field with the 16 limit makes the checked increment overflow-free by construction; this test pins the saturation boundary and the exact one-per-unwind decrement that the port's LOCK CMPXCHG recursion path must preserve (ticket CEP-96).

## Silent Failure Checklist

1. Fallbacks: none; the over-limit attempt is a typed refusal, never a silent grant or a clamped depth.
2. Truncation: none; the depth is a whole u16 compared against the named limit.
3. Wrapping: the limit check precedes the increment, so the counter cannot wrap past the u16 range.
4. Error codes: RecursionLimit for both over-limit entry points with the depth unchanged; anything else fails the test.
