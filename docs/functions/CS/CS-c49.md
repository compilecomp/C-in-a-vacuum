# test_boost_preserves_multiset_and_order

Function ID: CS-c49 (domain CS)

## Tier 1: Beginner

A test that the anti-starvation boost moves every waiting thread to level zero with each level's internal order preserved and every other level empty, and that an oversized population is refused without any change.

## Tier 2: Silicon Reality

Five threads across levels 0 (two), 1 (one), and 2 (two): after boost_all, level 0 holds all five in the concatenation order [A, B, C, D, E] (level 0 FIFO, then level 1, then level 2), levels 1 through 15 are empty, and the runnable count and watermark are unchanged. Overflow case: 64 threads at level 0 plus one at level 1 return BoostOverflow with the full state witness byte-identical. The boost conservation premise of the documented starvation bound is registered to Kani harness proof_boost_conserves_multiset (RUN RESOURCE-LIMITED in the recorded central run; the property is not established there), so this known-population scenario is the current concrete coverage.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted, including the state-identity comparison on the overflow path.
2. Truncation: none; per-level lengths compared exactly.
3. Wrapping: counters are asserted unchanged across the boost.
4. Error codes: BoostOverflow exactly when the population exceeds the level-zero capacity; the successful case is drained element-by-element.
