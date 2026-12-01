# proof_boost_conserves_multiset

Function ID: CS-b19 (domain CS)

## Tier 1: Beginner

A Kani harness proving the anti-starvation sweep is lossless: after the boost, the same threads come out, once each, every level above the top is empty, and the counters are unchanged.

## Tier 2: Silicon Reality

Bounded model: 3 enqueues at symbolic u8 levels with symbolic u64 identifiers; boost_all is asserted to succeed (the population is within the level-zero capacity). Post-conditions asserted: level zero holds exactly the population, every level above zero is empty, the runnable count is unchanged, and the full drain returns exactly the enqueued multiset once each (the shadow probe removes each matched identifier, so a duplicated or forged identifier fails the next match). Unwind 24 covers the 16-level loops. Result: RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; the equation size of the fixed 16x64 geometry exceeds the solver budget; the property is NOT established by that run and is not claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; identifiers are compared as full u64 values.
3. Wrapping: none in the harness logic; counters are asserted equal before and after the boost.
4. Error codes: the BoostOverflow arm (populations above capacity) is covered by test_boost_preserves_multiset_and_order, declared in the harness assumptions; harness panics mark broken preconditions.
